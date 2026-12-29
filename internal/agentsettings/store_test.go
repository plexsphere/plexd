package agentsettings

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// readStoredErr returns the content of the stored file in dir.
func readStoredErr(dir string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, FileName))
}

// readStored returns the content of the stored file in dir.
func readStored(t *testing.T, dir string) []byte {
	t.Helper()
	data, err := readStoredErr(dir)
	if err != nil {
		t.Fatalf("read the stored file: %v", err)
	}
	return data
}

// readStoredFile returns the stored file in dir, decoded.
func readStoredFile(t *testing.T, dir string) *storedFile {
	t.Helper()
	var f storedFile
	if err := json.Unmarshal(readStored(t, dir), &f); err != nil {
		t.Fatalf("decode the stored file: %v", err)
	}
	return &f
}

// writeStored writes f as the stored file in dir.
func writeStored(t *testing.T, dir string, f *storedFile) {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// confirmAllKeys applies allKeys under revA and confirms its trial.
func (h *harness) confirmAllKeys() {
	h.t.Helper()
	h.observe(blk(revA, allKeys))
	h.observe("")
}

// TestStore_WritesTheFile covers the file after an applied block: mode 0600
// (not checked on Windows), the revision, the delivered keys, the values in
// force and the sealed envelope, and neither the password nor a
// Proxy-Authorization value.
func TestStore_WritesTheFile(t *testing.T) {
	h := newHarness(t)
	h.confirmAllKeys()
	info, err := os.Stat(filepath.Join(h.dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	data := readStored(t, h.dir)
	f := readStoredFile(t, h.dir)
	if f.Version != 1 || f.NodeID != mgrNodeID || f.Revision != revA {
		t.Errorf("version %d, node %q, revision %q, want 1, %s, %s", f.Version, f.NodeID, f.Revision, mgrNodeID, revA)
	}
	if strings.Join(f.Delivered, ",") != strings.Join(Catalog, ",") {
		t.Errorf("delivered = %q, want every key", f.Delivered)
	}
	if a := f.Applied; a.LogLevel == nil || *a.LogLevel != "debug" || a.HeartbeatIntervalSeconds == nil ||
		*a.HeartbeatIntervalSeconds != 30 || a.ReconcileIntervalSeconds == nil || *a.ReconcileIntervalSeconds != 20 {
		t.Errorf("applied = %s, want debug, 30 and 20", mustJSON(t, f.Applied))
	}
	if p := f.Path; p.Proxy == nil || p.Proxy.PasswordID != pwFirst || len(p.UplinkChoice) != 2 ||
		p.DiscoveryEnabled == nil || *p.DiscoveryEnabled {
		t.Errorf("path = %s, want the delivered tuple", mustJSON(t, f.Path))
	}
	if len(f.ProxyPasswords) != 1 || f.ProxyPasswords[0].PasswordID != pwFirst {
		t.Fatalf("proxy_passwords = %s, want the envelope of %s", mustJSON(t, f.ProxyPasswords), pwFirst)
	}
	if pw, err := openProxyPassword(h.nsk, f.ProxyPasswords[0].Envelope, mgrNodeID, pwFirst); err != nil || string(pw) != passwordOf(pwFirst) {
		t.Errorf("the stored envelope does not open to the password: %v", err)
	}
	basic := base64.StdEncoding.EncodeToString([]byte("ops:" + passwordOf(pwFirst)))
	for _, secret := range []string{passwordOf(pwFirst), basic, "Proxy-Authorization"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("the stored file holds %q:\n%s", secret, data)
		}
	}
	if !strings.Contains(string(data), `"heartbeat_interval_seconds":30`) || !strings.Contains(string(data), `"uplink_choice":[`) {
		t.Errorf("the stored file lacks the wire member names:\n%s", data)
	}
}

// TestStore_WritesOnlyOnChange covers the write: an Observe that changes
// nothing leaves the file alone.
func TestStore_WritesOnlyOnChange(t *testing.T) {
	h := newHarness(t)
	h.confirmAllKeys()
	path := filepath.Join(h.dir, FileName)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	h.observe(blk(revA, allKeys))
	if _, err := os.Stat(path); err == nil {
		t.Errorf("an unchanged pull wrote the file again")
	}
	h.observe(blk(revB, allKeys))
	if _, err := os.Stat(path); err != nil {
		t.Errorf("a new revision did not write the file: %v", err)
	}
}

// TestRestore_NoFile covers a data directory without the file: nothing
// applies, the report has no revision and only not_delivered entries, and
// Notify follows. A pull without the block writes no file.
func TestRestore_NoFile(t *testing.T) {
	h := newHarness(t)
	h.m.Restore()
	h.wantCalls()
	if h.notifies.Load() != 1 {
		t.Errorf("notifies = %d, want 1", h.notifies.Load())
	}
	r := h.report()
	if r.Revision != nil {
		t.Errorf("revision = %q, want none", *r.Revision)
	}
	for _, e := range r.Settings {
		if e.State != string(StateNotDelivered) {
			t.Errorf("%s = %s, want not_delivered", e.Key, e.State)
		}
	}
	h.observe("")
	if _, err := readStoredErr(h.dir); err == nil {
		t.Errorf("a pull without the block wrote the file")
	}
}

// TestRestore_AppliesStoredValues covers a restart: Restore applies the
// stored level, proxy with its password, choice and discovery switch
// before any Observe, calls no interval setter, and the getters return the
// stored intervals. The report is rebuilt from the file, and the next equal
// block applies nothing: it only hands the NTP servers over again.
func TestRestore_AppliesStoredValues(t *testing.T) {
	h := newHarness(t)
	h.confirmAllKeys()
	n := h.restart()
	n.m.Restore()
	n.wantCalls(
		"SetLogLevel(debug)",
		"SetSTUNServers(stun.site.example:3478)",
		"SetNTPServers(ntp.site.example)",
		"SetProxy("+proxyOne+" password="+passwordOf(pwFirst)+")",
		"SetUplinkChoice("+uplinkB+","+uplinkA+")",
		"SetDiscovery(false)",
	)
	n.wantFetches()
	if n.m.HeartbeatInterval() != 30*time.Second || n.m.ReconcileInterval() != 20*time.Second || n.m.LogLevel() != "debug" {
		t.Errorf("getters = %s, %s, %s, want the stored values", n.m.HeartbeatInterval(), n.m.ReconcileInterval(), n.m.LogLevel())
	}
	if n.notifies.Load() != 1 || n.triggers.Load() != 0 {
		t.Errorf("notifies %d, triggers %d, want 1 and 0", n.notifies.Load(), n.triggers.Load())
	}
	if got, want := n.report(), h.report(); !reportsEqual(got, want) {
		t.Errorf("the restored report differs from the one before the restart:\n got %s\nwant %s", mustJSON(t, got), mustJSON(t, want))
	}
	if lines := n.logs.lines("delivered agent settings restored"); len(lines) != 1 {
		t.Errorf("restored lines = %q, want one", lines)
	}
	n.observe(blk(revA, allKeys))
	n.wantCalls("SetNTPServers(ntp.site.example)")
	n.wantFetches()
	if n.m.trial != nil {
		t.Errorf("the equal block after the restore started a trial")
	}
}

// TestRestore_RefusesForeignFiles covers a file of version 2, one of
// another node and one cut in half: each is not restored with one Warn,
// applies nothing, and the next applied block replaces it.
func TestRestore_RefusesForeignFiles(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, data []byte) []byte
		want   string
	}{
		{"version 2", func(t *testing.T, data []byte) []byte {
			return []byte(strings.Replace(string(data), `"version":1`, `"version":2`, 1))
		}, "version 2"},
		{"another node", func(t *testing.T, data []byte) []byte {
			return []byte(strings.Replace(string(data), mgrNodeID, uplinkA, 1))
		}, "belong to node"},
		{"cut in half", func(t *testing.T, data []byte) []byte {
			return data[:len(data)/2]
		}, "do not decode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.confirmAllKeys()
			path := filepath.Join(h.dir, FileName)
			if err := os.WriteFile(path, tt.mutate(t, readStored(t, h.dir)), 0o600); err != nil {
				t.Fatal(err)
			}
			n := h.restart()
			n.m.Restore()
			n.wantCalls()
			lines := n.logs.lines("stored agent settings not restored")
			if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], tt.want) {
				t.Errorf("not restored lines = %q, want one Warn with %q", lines, tt.want)
			}
			if r := n.report(); r.Revision != nil {
				t.Errorf("revision = %q, want none", *r.Revision)
			}
			n.observe(blk(revB, `"log_level":"warn"`))
			if f := readStoredFile(t, n.dir); f.Version != 1 || f.NodeID != mgrNodeID || f.Revision != revB {
				t.Errorf("the next block did not replace the file: %+v", f)
			}
		})
	}
}

// TestRestore_RefusedWithoutConsent covers Restore with
// agent_settings.accept false: the file is removed, nothing applies, the
// Info line names the delivered keys, the report names the file's revision
// and those keys as refused, and a later start reports no revision.
func TestRestore_RefusedWithoutConsent(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"log_level":"debug",`+proxyMember(proxyOne, pwFirst)))
	h.observe("")
	n := h.restart(refusing)
	n.m.Restore()
	n.wantCalls()
	if _, err := readStoredErr(n.dir); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
	lines := n.logs.lines("delivered agent settings refused: agent_settings.accept is false")
	if len(lines) != 1 || !strings.Contains(lines[0], "keys=\"[log_level proxy]\"") {
		t.Errorf("refused lines = %q, want one naming log_level and proxy", lines)
	}
	r := n.report()
	if r.Revision == nil || *r.Revision != revA || r.Accepts {
		t.Errorf("report revision %v, accepts %v, want %s and false", r.Revision, r.Accepts, revA)
	}
	n.wantEntry(KeyLogLevel, SourceDefault, StateRefused, "info", "")
	n.wantEntry(KeyProxy, SourceDefault, StateRefused, "-", "")
	n.wantEntry(KeyHeartbeatInterval, SourceDefault, StateNotDelivered, "1m0s", "")

	later := n.restart(refusing)
	later.m.Restore()
	if r := later.report(); r.Revision != nil {
		t.Errorf("a later start reports the revision %s, want none", *r.Revision)
	}
}

// TestRestore_PinnedProxy covers Restore with the proxy pinned: every
// stored key but the proxy applies, and the proxy reads pinned.
func TestRestore_PinnedProxy(t *testing.T) {
	h := newHarness(t)
	h.confirmAllKeys()
	n := h.restart(pinned(KeyProxy))
	n.m.Restore()
	n.wantCalls(
		"SetLogLevel(debug)",
		"SetSTUNServers(stun.site.example:3478)",
		"SetNTPServers(ntp.site.example)",
		"SetUplinkChoice("+uplinkB+","+uplinkA+")",
		"SetDiscovery(false)",
	)
	n.wantEntry(KeyProxy, SourceLocal, StatePinned, "-", "")
	n.wantEntry(KeyUplinkChoice, SourceControlPlane, StateApplied, uplinkB+","+uplinkA, "")
	n.observe(blk(revA, allKeys))
	n.wantCalls("SetNTPServers(ntp.site.example)")
	n.wantFetches()
}

// TestRestore_ResumesATrial covers a stored trial: it is applied at start
// in place of the confirmed path, sends no Notify, and with no pull is
// rolled back after a full trial_timeout counted from Run's start.
func TestRestore_ResumesATrial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
		n := h.restart()
		n.m.Restore()
		n.wantCalls("SetProxy(" + proxyOne + " password=" + passwordOf(pwFirst) + ")")
		if n.notifies.Load() != 0 {
			t.Errorf("Notify after Restore resumed a trial")
		}
		time.Sleep(time.Hour)
		stop := startRun(t, n.m)
		defer stop()
		time.Sleep(29 * time.Second)
		synctest.Wait()
		n.wantCalls()
		time.Sleep(time.Second)
		synctest.Wait()
		n.wantCalls("SetProxy(nil)")
		n.wantEntry(KeyProxy, SourceDefault, StateRolledBack, "-", "no state pull succeeded within 30s")
		if n.notifies.Load() != 1 {
			t.Errorf("notifies = %d, want 1 after the rollback", n.notifies.Load())
		}
	})
}

// TestRestore_DropsARejectionThatIsNotFinal covers a stored rejection whose
// window did not end: it is dropped, so the first pull trials the value
// again. A final one is kept.
func TestRestore_DropsARejectionThatIsNotFinal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		h.observe(blk(revA, proxyMember(proxyOne, "")))
		time.Sleep(30 * time.Second)
		synctest.Wait()
		stop()
		if f := readStoredFile(t, h.dir); f.Rejected == nil || f.Rejected.Final {
			t.Fatalf("stored rejected = %+v, want one not final", f.Rejected)
		}
		n := h.restart()
		n.m.Restore()
		n.wantCalls()
		n.wantEntry(KeyProxy, SourceDefault, StateRolledBack, "-", "no state pull succeeded within 30s")
		if f := readStoredFile(t, n.dir); f.Rejected != nil {
			t.Errorf("stored rejected = %+v after Restore, want it dropped", f.Rejected)
		}
		n.observe(blk(revA, proxyMember(proxyOne, "")))
		n.wantCalls("SetProxy(" + proxyOne + " password=)")
	})

	h := newHarness(t)
	h.observe(blk(revA, proxyMember(proxyOne, "")))
	h.m.mu.Lock()
	h.m.rollbackLocked()
	h.m.mu.Unlock()
	h.observe(blk(revA, proxyMember(proxyOne, "")))
	n := h.restart()
	n.m.Restore()
	n.observe(blk(revA, proxyMember(proxyOne, "")))
	n.wantCalls()
	n.wantEntry(KeyProxy, SourceDefault, StateRolledBack, "-", "no state pull succeeded within 30s")
}

// TestRestore_EnvelopeThatDoesNotOpen covers a stored envelope that does
// not open under the node secret key: the stored proxy is dropped with a
// Warn, the local proxy applies, and the next pull fetches the password
// again.
func TestRestore_EnvelopeThatDoesNotOpen(t *testing.T) {
	h := newHarness(t)
	h.confirmAllKeys()
	f := readStoredFile(t, h.dir)
	f.ProxyPasswords[0].Envelope = sealPassword(t, h.nsk, mgrNodeID, pwSecond, []byte("other"))
	writeStored(t, h.dir, f)

	n := h.restart()
	n.m.Restore()
	n.wantCalls(
		"SetLogLevel(debug)",
		"SetSTUNServers(stun.site.example:3478)",
		"SetNTPServers(ntp.site.example)",
		"SetUplinkChoice("+uplinkB+","+uplinkA+")",
		"SetDiscovery(false)",
	)
	lines := n.logs.lines("stored delivered proxy dropped")
	if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "proxy password envelope does not open") {
		t.Errorf("dropped lines = %q, want one Warn with the detail", lines)
	}
	n.wantEntry(KeyProxy, SourceDefault, StateFailed, "-", "proxy password envelope does not open")
	n.observe(blk(revA, allKeys))
	n.wantFetches(pwFirst)
	n.wantCalls("SetNTPServers(ntp.site.example)", "SetProxy("+proxyOne+" password="+passwordOf(pwFirst)+")")
}

// TestRestore_ProxyCheckProxyRefuses covers a stored proxy CheckProxy now
// refuses: it is dropped with a Warn naming CheckProxy's text.
func TestRestore_ProxyCheckProxyRefuses(t *testing.T) {
	h := newHarness(t)
	h.confirmAllKeys()
	n := h.restart()
	n.applier.check = func(api.ProxyOverride) error { return errors.New("tls_insecure_skip_verify is set") }
	n.m.Restore()
	if lines := n.logs.lines("stored delivered proxy dropped"); len(lines) != 1 || !strings.Contains(lines[0], "tls_insecure_skip_verify is set") {
		t.Errorf("dropped lines = %q", lines)
	}
	n.wantEntry(KeyProxy, SourceDefault, StateInvalid, "-", "tls_insecure_skip_verify is set")
}

// TestRestore_ReportFromTheFile covers the report at start for each stored
// state: a fault keeps its state and detail, and a final rejection reads
// rolled_back.
func TestRestore_ReportFromTheFile(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"log_level":"debug","heartbeat_interval_seconds":9,"uplink_choice":["`+uplinkA+`"]`))
	h.observe("")
	n := h.restart(pinned(KeyUplinkChoice))
	n.m.Restore()
	n.wantEntry(KeyLogLevel, SourceControlPlane, StateApplied, "debug", "")
	n.wantEntry(KeyHeartbeatInterval, SourceDefault, StateInvalid, "1m0s", "not 10 to 3600 whole seconds")
	n.wantEntry(KeyUplinkChoice, SourceLocal, StatePinned, "-", "")
	n.wantEntry(KeyReconcileInterval, SourceDefault, StateNotDelivered, "1m0s", "")
}

// TestStore_FailedWriteInAReadOnlyDirectory covers the issue's case of a
// read-only data directory: one Warn across three pulls, the settings stay
// applied, and once the directory is writable again the write succeeds.
// Windows ignores a directory's write bit and root ignores it everywhere,
// so the test runs only where the mode refuses the write.
func TestStore_FailedWriteInAReadOnlyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ignores the write bit of a directory")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	h := newHarness(t, func(o *Options) { o.DataDir = dir })
	h.observe(blk(revA, `"log_level":"debug"`))
	h.observe(blk(revB, `"log_level":"warn"`))
	h.observe(blk(revB, `"log_level":"warn"`))
	if n := h.logs.count("agent settings not stored"); n != 1 {
		t.Errorf("'agent settings not stored' logged %d times over three pulls, want once:\n%s", n, h.logs)
	}
	if h.m.LogLevel() != "warn" {
		t.Errorf("LogLevel() = %q, want warn applied despite the failed write", h.m.LogLevel())
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h.observe(blk(revB, `"log_level":"warn"`))
	if n := h.logs.count("agent settings not stored"); n != 1 {
		t.Errorf("'agent settings not stored' logged %d times after the fix, want still once", n)
	}
	if n := h.logs.count("agent settings stored again"); n != 1 {
		t.Errorf("'agent settings stored again' logged %d times, want once", n)
	}
	if f := readStoredFile(t, dir); f.Revision != revB {
		t.Errorf("stored revision = %q, want %s", f.Revision, revB)
	}
}

// TestStore_FailedWriteLogsOnce covers a data directory that is a regular
// file: one Warn across three pulls, the settings stay applied, and once
// the directory is fixed the write succeeds with no further Warn.
func TestStore_FailedWriteLogsOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(dir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(o *Options) { o.DataDir = dir })
	h.observe(blk(revA, `"log_level":"debug"`))
	h.observe(blk(revB, `"log_level":"warn"`))
	h.observe(blk(revB, `"log_level":"warn"`))
	if n := h.logs.count("agent settings not stored"); n != 1 {
		t.Errorf("'agent settings not stored' logged %d times over three pulls, want once:\n%s", n, h.logs)
	}
	if line := h.logs.lines("agent settings not stored"); len(line) == 1 && !strings.Contains(line[0], "level=WARN") {
		t.Errorf("the failure is not a Warn: %s", line[0])
	}
	if h.m.LogLevel() != "warn" {
		t.Errorf("LogLevel() = %q, want warn applied despite the failed write", h.m.LogLevel())
	}

	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h.observe(blk(revB, `"log_level":"warn"`))
	if n := h.logs.count("agent settings not stored"); n != 1 {
		t.Errorf("'agent settings not stored' logged %d times after the fix, want still once", n)
	}
	if n := h.logs.count("agent settings stored again"); n != 1 {
		t.Errorf("'agent settings stored again' logged %d times, want once", n)
	}
	if f := readStoredFile(t, dir); f.Revision != revB {
		t.Errorf("stored revision = %q, want %s", f.Revision, revB)
	}
}

// TestStore_STUNServersRoundTrip covers a delivered list: the file holds
// it as applied.stun_servers, and after a restart Restore calls
// SetSTUNServers with it before the first pull.
func TestStore_STUNServersRoundTrip(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"stun_servers":["stun.site.example:3478","[2001:db8::1]:3478"]`))
	if data := readStored(t, h.dir); !strings.Contains(string(data), `"applied":{"stun_servers":["stun.site.example:3478","[2001:db8::1]:3478"]}`) {
		t.Errorf("the stored file lacks applied.stun_servers:\n%s", data)
	}
	n := h.restart()
	n.m.Restore()
	n.wantCalls("SetSTUNServers(stun.site.example:3478,[2001:db8::1]:3478)")
	n.wantEntry(KeySTUNServers, SourceControlPlane, StateApplied, "stun.site.example:3478,[2001:db8::1]:3478", "")
}

// TestRestore_RefusesStoredSTUNServers covers a stored applied.stun_servers
// a delivered block could not carry: the file is not restored, with one
// Warn, and nothing applies.
func TestRestore_RefusesStoredSTUNServers(t *testing.T) {
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = "stun" + string(rune('a'+i)) + ".site.example:3478"
	}
	for _, tt := range []struct {
		name    string
		servers []string
	}{
		{"an uppercase name", []string{"STUN.x:1"}},
		{"nine entries", nine},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.observe(blk(revA, `"stun_servers":["stun.site.example:3478"]`))
			f := readStoredFile(t, h.dir)
			f.Applied.STUNServers = tt.servers
			writeStored(t, h.dir, f)
			n := h.restart()
			n.m.Restore()
			n.wantCalls()
			lines := n.logs.lines("stored agent settings not restored")
			if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "applied: stun_servers not 1 to 8 distinct host:port servers") {
				t.Errorf("not restored lines = %q, want one Warn naming applied: stun_servers", lines)
			}
			n.wantEntry(KeySTUNServers, SourceDefault, StateNotDelivered, builtinSTUNServers, "")
		})
	}
}

// TestRestore_STUNServersAbsentOrPinned covers a version 1 file without
// applied.stun_servers, written before the key existed, which restores
// with no SetSTUNServers call, and a stored list once the configuration
// pins stun_servers, which is not restored.
func TestRestore_STUNServersAbsentOrPinned(t *testing.T) {
	t.Run("a file without the member", func(t *testing.T) {
		h := newHarness(t)
		h.observe(blk(revA, `"log_level":"debug"`))
		if data := readStored(t, h.dir); strings.Contains(string(data), "stun_servers") {
			t.Fatalf("the stored file names stun_servers without a delivered list:\n%s", data)
		}
		n := h.restart()
		n.m.Restore()
		n.wantCalls("SetLogLevel(debug)")
		n.wantEntry(KeySTUNServers, SourceDefault, StateNotDelivered, builtinSTUNServers, "")
	})
	t.Run("pinned", func(t *testing.T) {
		h := newHarness(t)
		h.observe(blk(revA, `"stun_servers":["stun.site.example:3478"]`))
		n := h.restart(pinned(KeySTUNServers))
		n.m.Restore()
		n.wantCalls()
		n.wantEntry(KeySTUNServers, SourceLocal, StatePinned, builtinSTUNServers, "")
	})
}

// TestManager_RestoreNTPServers covers a stored list: Restore hands it to
// SetNTPServers before any pull. An error reads failed with its text, is
// logged once also over the next equal block, and heals at the first
// recheck. A stored invalid stays, and the stored list is in force beside
// it when SetNTPServers takes it.
func TestManager_RestoreNTPServers(t *testing.T) {
	t.Run("in force", func(t *testing.T) {
		h := newHarness(t)
		h.observe(blk(revA, ntpMember))
		n := h.restart()
		n.m.Restore()
		n.wantCalls(ntpCall)
		n.wantEntry(KeyNTPServers, SourceControlPlane, StateApplied, ntpValue, "")
		if lines := n.logs.lines("delivered agent settings restored"); len(lines) != 1 || !strings.Contains(lines[0], "keys=[ntp_servers]") {
			t.Errorf("restored lines = %q, want one naming ntp_servers", lines)
		}
	})

	t.Run("port held", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newHarness(t)
			h.observe(blk(revA, ntpMember))
			h.applier.setNTPErr(errors.New(ntpPortHeld))
			n := h.restart()
			n.m.Restore()
			n.wantCalls(ntpCall)
			n.wantEntry(KeyNTPServers, SourceDefault, StateFailed, "-", ntpPortHeld)
			if c := n.logs.count("delivered agent settings restored"); c != 0 {
				t.Errorf("a list that is not in force is logged as restored:\n%s", n.logs)
			}
			n.observe(blk(revA, ntpMember))
			lines := n.logs.lines(logNotApplied)
			if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "key=ntp_servers") ||
				!strings.Contains(lines[0], ntpPortHeld) {
				t.Errorf("not applied lines = %q, want one Warn with the key and the detail", lines)
			}

			stop := startRun(t, n.m)
			defer stop()
			n.applier.setNTPErr(nil)
			time.Sleep(30 * time.Second)
			synctest.Wait()
			n.wantEntry(KeyNTPServers, SourceControlPlane, StateApplied, ntpValue, "")
		})
	})

	for _, tt := range []struct {
		name       string
		err        error
		source     Source
		value      string
		notApplied int
	}{
		{"a stored invalid with the list in force", nil, SourceControlPlane, ntpValue, 0},
		{"a stored invalid with the port held", errors.New(ntpPortHeld), SourceDefault, "-", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.observe(blk(revA, ntpMember))
			h.observe(blk(revB, `"ntp_servers":[]`))
			h.applier.setNTPErr(tt.err)
			n := h.restart()
			n.m.Restore()
			n.wantCalls(ntpCall)
			n.wantEntry(KeyNTPServers, tt.source, StateInvalid, tt.value, detailNTPServers)
			if c := n.logs.count(logNotApplied); c != tt.notApplied {
				t.Errorf("%q logged %d times, want %d", logNotApplied, c, tt.notApplied)
			}
		})
	}
}

// TestManager_StoredNTPServers covers applied.ntp_servers in the file: a
// list whose port is held is stored without a fault, so a restart on a free
// port reads applied. A list that breaks the key's rule refuses the whole
// file, a file without the member restores as before, and a pinned key is
// not restored.
func TestManager_StoredNTPServers(t *testing.T) {
	// stored returns a harness whose file holds a list with a held port and
	// a log level, after mutate changed the file's text.
	stored := func(t *testing.T, mutate func(data string) string) *harness {
		t.Helper()
		h := newHarness(t)
		h.applier.setNTPErr(errors.New(ntpPortHeld))
		h.observe(blk(revA, `"log_level":"debug",`+ntpMember))
		h.applier.setNTPErr(nil)
		data := mutate(string(readStored(t, h.dir)))
		if err := os.WriteFile(filepath.Join(h.dir, FileName), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return h
	}
	const storedMember = `,"ntp_servers":["ntp1.site.example","192.0.2.1"]`

	t.Run("a held port writes no fault", func(t *testing.T) {
		h := stored(t, func(data string) string {
			if !strings.Contains(data, `"applied":{"log_level":"debug"`+storedMember+`}`) || strings.Contains(data, "faults") {
				t.Errorf("the stored file is not the list without a fault:\n%s", data)
			}
			return data
		})
		n := h.restart()
		n.m.Restore()
		n.wantCalls("SetLogLevel(debug)", ntpCall)
		n.wantEntry(KeyNTPServers, SourceControlPlane, StateApplied, ntpValue, "")
	})

	for _, tt := range []struct{ name, list string }{
		{"an empty list", `[]`},
		{"a loopback address", `["127.0.0.1"]`},
		{"nine entries", `["n1","n2","n3","n4","n5","n6","n7","n8","n9"]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := stored(t, func(data string) string {
				return strings.Replace(data, storedMember, `,"ntp_servers":`+tt.list, 1)
			})
			n := h.restart()
			n.m.Restore()
			n.wantCalls()
			lines := n.logs.lines("stored agent settings not restored")
			if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") ||
				!strings.Contains(lines[0], "applied: ntp_servers not 1 to 8 distinct NTP server names or addresses") {
				t.Errorf("not restored lines = %q, want one Warn naming applied: ntp_servers", lines)
			}
			n.wantEntry(KeyNTPServers, SourceDefault, StateNotDelivered, "-", "")
			n.wantEntry(KeyLogLevel, SourceDefault, StateNotDelivered, "info", "")
		})
	}

	t.Run("a file without the member", func(t *testing.T) {
		h := stored(t, func(data string) string {
			return strings.Replace(strings.Replace(data, storedMember, "", 1), `,"ntp_servers"`, "", 1)
		})
		if data := string(readStored(t, h.dir)); strings.Contains(data, "ntp") {
			t.Fatalf("the stored file still names the key:\n%s", data)
		}
		n := h.restart()
		n.m.Restore()
		n.wantCalls("SetLogLevel(debug)")
		n.wantEntry(KeyLogLevel, SourceControlPlane, StateApplied, "debug", "")
		n.wantEntry(KeyNTPServers, SourceDefault, StateNotDelivered, "-", "")
	})

	t.Run("pinned", func(t *testing.T) {
		h := stored(t, func(data string) string { return data })
		n := h.restart(pinned(KeyNTPServers))
		n.m.Restore()
		n.wantCalls("SetLogLevel(debug)")
		n.wantEntry(KeyNTPServers, SourceLocal, StatePinned, "-", "")
		if f := readStoredFile(t, n.dir); f.Applied.NTPServers != nil {
			t.Errorf("applied.ntp_servers = %q after Restore, want it dropped for the pinned key", f.Applied.NTPServers)
		}
	})
}
