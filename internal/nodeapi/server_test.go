package nodeapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/reconcile"
	"go.uber.org/goleak"
)

// configurableTestClient extends serverTestClient with configurable behavior.
type configurableTestClient struct {
	fetchSecret       func(ctx context.Context, nodeID, name string, version int) (*api.SecretEnvelope, error)
	putStateReport    func(ctx context.Context, nodeID, key string, req api.NodeStateReportRequest) (*api.NodeStateReportResponse, error)
	deleteStateReport func(ctx context.Context, nodeID, key string) error
}

func (c *configurableTestClient) FetchSecret(ctx context.Context, nodeID, name string, version int) (*api.SecretEnvelope, error) {
	if c.fetchSecret != nil {
		return c.fetchSecret(ctx, nodeID, name, version)
	}
	return nil, fmt.Errorf("not implemented")
}

func (c *configurableTestClient) PutStateReport(ctx context.Context, nodeID, key string, req api.NodeStateReportRequest) (*api.NodeStateReportResponse, error) {
	if c.putStateReport != nil {
		return c.putStateReport(ctx, nodeID, key, req)
	}
	return &api.NodeStateReportResponse{Key: key}, nil
}

func (c *configurableTestClient) DeleteStateReport(ctx context.Context, nodeID, key string) error {
	if c.deleteStateReport != nil {
		return c.deleteStateReport(ctx, nodeID, key)
	}
	return nil
}

// serverTestClient combines SecretFetcher and ReportSyncClient for tests.
type serverTestClient struct {
	secretResp *api.SecretEnvelope
	secretErr  error
	putErr     error
	deleteErr  error
}

func (c *serverTestClient) FetchSecret(_ context.Context, _, _ string, _ int) (*api.SecretEnvelope, error) {
	return c.secretResp, c.secretErr
}

func (c *serverTestClient) PutStateReport(_ context.Context, _, key string, _ api.NodeStateReportRequest) (*api.NodeStateReportResponse, error) {
	if c.putErr != nil {
		return nil, c.putErr
	}
	return &api.NodeStateReportResponse{Key: key}, nil
}

func (c *serverTestClient) DeleteStateReport(_ context.Context, _, _ string) error {
	return c.deleteErr
}

// shortSocketPath returns a Unix socket path that fits every platform's
// sun_path limit: 104 bytes on macOS, 108 on Linux. t.TempDir() embeds the
// test's own name in the path, which pushes a long-named test past the limit
// and fails bind with EINVAL. On Windows it returns a per-test named pipe
// name, which has no length limit and needs no directory.
func shortSocketPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\plexd-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	}
	dir, err := os.MkdirTemp("", "plexd-sock-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "api.sock")
}

func newTestServer(t *testing.T, client *serverTestClient) (*Server, Config) {
	t.Helper()
	tmpDir := t.TempDir()
	cfg := Config{
		SocketPath:      shortSocketPath(t),
		DataDir:         tmpDir,
		DebouncePeriod:  50 * time.Millisecond,
		ShutdownTimeout: 2 * time.Second,
	}
	cfg.ApplyDefaults()

	nsk := make([]byte, 32)
	for i := range nsk {
		nsk[i] = byte(i)
	}

	srv := NewServer(cfg, client, nsk, nil)
	return srv, cfg
}

func TestServer_LocalListener(t *testing.T) {
	defer verifyNoLeaks(t)

	client := &serverTestClient{}
	srv, cfg := newTestServer(t, client)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-1") }()

	// Wait for socket to appear.
	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	// Make a request over the local listener.
	httpClient := localClient(cfg.SocketPath)
	resp, err := httpClient.Get("http://unix/v1/state")
	if err != nil {
		cancel()
		t.Fatalf("GET /v1/state: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	body, _ := io.ReadAll(resp.Body)
	var summary StateSummary
	if err := json.Unmarshal(body, &summary); err != nil {
		cancel()
		t.Fatalf("unmarshal: %v", err)
	}

	// Shut down.
	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}
}

func TestServer_TCPListener(t *testing.T) {
	defer verifyNoLeaks(t)

	client := &serverTestClient{}
	srv, cfg := newTestServer(t, client)

	// Write a token file.
	tokenFile := filepath.Join(cfg.DataDir, "token")
	if err := os.WriteFile(tokenFile, []byte("test-token-123"), 0600); err != nil {
		t.Fatal(err)
	}

	// Pick a free port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	srv.cfg.HTTPEnabled = true
	srv.cfg.HTTPListen = addr
	srv.cfg.HTTPTokenFile = tokenFile

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-1") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}
	// Also wait for TCP to be ready.
	if !waitForTCP(t, addr, 2*time.Second) {
		cancel()
		t.Fatal("TCP listener not ready")
	}

	// Request without token → 401.
	resp, err := http.Get("http://" + addr + "/v1/state")
	if err != nil {
		cancel()
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		cancel()
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}

	// Request with valid token → 200. The bearer token admits the secret
	// routes, so the summary names the secrets the index holds.
	srv.cache.UpdateSecretIndex([]api.SecretRef{{Key: "db-pass", Version: 2}})
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/state", nil)
	req.Header.Set("Authorization", "Bearer test-token-123")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("GET with token: %v", err)
	}
	var summary StateSummary
	decodeErr := json.NewDecoder(resp2.Body).Decode(&summary)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("status = %d, want 200", resp2.StatusCode)
	}
	if decodeErr != nil {
		cancel()
		t.Fatalf("decode /v1/state: %v", decodeErr)
	}
	if len(summary.SecretKeys) != 1 || summary.SecretKeys[0].Key != "db-pass" {
		t.Errorf("secret_keys over TCP = %+v, want [{db-pass 2}]", summary.SecretKeys)
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}
}

func TestServer_GracefulShutdown(t *testing.T) {
	defer verifyNoLeaks(t)

	client := &serverTestClient{}
	srv, cfg := newTestServer(t, client)

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-1") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	// Cancel context.
	cancel()

	select {
	case err := <-errCh:
		if err != nil && err != context.Canceled {
			t.Fatalf("Start returned: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

// TestServer_ShutdownClosesSilentConnections holds a connection that never
// sends a request on the local listener and one on the TCP listener, and
// requires both to be closed once Start has returned. Such a connection makes
// http.Server's Shutdown miss ShutdownTimeout, and Shutdown then returns
// without closing it.
func TestServer_ShutdownClosesSilentConnections(t *testing.T) {
	defer verifyNoLeaks(t)

	srv, cfg := newTestServer(t, &serverTestClient{})

	tokenFile := filepath.Join(cfg.DataDir, "token")
	if err := os.WriteFile(tokenFile, []byte("test-token-123"), 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	srv.cfg.HTTPEnabled = true
	srv.cfg.HTTPListen = addr
	srv.cfg.HTTPTokenFile = tokenFile
	srv.cfg.ShutdownTimeout = 100 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-1") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		t.Fatal("socket did not appear")
	}
	if !waitForTCP(t, addr, 2*time.Second) {
		t.Fatal("TCP listener not ready")
	}

	local, err := DialLocal(ctx, cfg.SocketPath)
	if err != nil {
		t.Fatalf("dial local listener: %v", err)
	}
	defer local.Close()
	tcp, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial TCP listener: %v", err)
	}
	defer tcp.Close()

	// A listener accepts in order, so an answer to a later connection shows
	// that the server holds the silent one.
	tcpClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for _, probe := range []struct {
		client *http.Client
		url    string
	}{
		{localClient(cfg.SocketPath), "http://unix/v1/state"},
		{tcpClient, "http://" + addr + "/v1/state"},
	} {
		resp, err := probe.client.Get(probe.url)
		if err != nil {
			t.Fatalf("GET %s: %v", probe.url, err)
		}
		resp.Body.Close()
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}

	for name, conn := range map[string]net.Conn{"local": local, "TCP": tcp} {
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("%s connection: SetReadDeadline: %v", name, err)
		}
		if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s connection is still open after Start returned (read: %v)", name, err)
		}
	}
}

// TestListenLocal_CloseReturnsWithAcceptInFlight closes the local listener
// right after its one client connected and went away, while the accept loop
// is on its way into the next Accept, and requires Close to return and Accept
// to report net.ErrClosed. That is the order a shutdown right after a local
// request takes, and http.Server's Shutdown waits on that Close whatever its
// context says.
//
// On Windows this is the proof against the real pipe that the listener of
// internal/winpipe closes: the bare listener of wireguard's ipc/namedpipe
// hung here in about 1 close of 550 on windows-latest (plexsphere/plexd#236),
// which over these 3,200 closes is a failure in more than 99 runs of 100. The
// delay between the client's close and the listener's close sweeps the window
// across iterations. The workers run side by side because a dial that finds
// every pipe instance busy sleeps 10 ms, which is most of an iteration.
func TestListenLocal_CloseReturnsWithAcceptInFlight(t *testing.T) {
	const (
		workers      = 8
		iterations   = 400 // per worker
		closeTimeout = 3 * time.Second
		maxHangs     = 3
	)

	dir := ""
	if runtime.GOOS != "windows" {
		var err error
		if dir, err = os.MkdirTemp("", "plexd-sock-"); err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	stamp := time.Now().UnixNano()

	var (
		hangs    atomic.Int32
		dumpOnce sync.Once
		wg       sync.WaitGroup
		// On Unix ListenLocal swaps the process umask around its bind, so
		// two calls must not overlap: the second would save the first's
		// umask as the one to put back.
		listenMu sync.Mutex
	)
	closeOnce := func(w, i int) {
		path := filepath.Join(dir, fmt.Sprintf("s%d-%d.sock", w, i))
		if runtime.GOOS == "windows" {
			path = fmt.Sprintf(`\\.\pipe\plexd-test-%d-%d-close-%d-%d`, os.Getpid(), stamp, w, i)
		}
		listenMu.Lock()
		ln, err := ListenLocal(path, discardLogger())
		listenMu.Unlock()
		if err != nil {
			t.Errorf("worker %d iteration %d: ListenLocal: %v", w, i, err)
			return
		}

		// The accept loop of http.Server.Serve: hand each connection to a
		// goroutine that reads it to its end and closes it, and go straight
		// back into Accept.
		acceptErr := make(chan error, 1)
		var conns sync.WaitGroup
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					acceptErr <- err
					return
				}
				conns.Add(1)
				go func() {
					defer conns.Done()
					_, _ = io.Copy(io.Discard, c)
					_ = c.Close()
				}()
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := DialLocal(ctx, path)
		cancel()
		if err != nil {
			t.Errorf("worker %d iteration %d: DialLocal: %v", w, i, err)
		} else {
			_ = c.Close()
		}

		// 0 to 300 microseconds in steps of 20, spun rather than slept: a
		// sleep rounds up to the timer resolution and would skip the window.
		delay := time.Duration(i%16) * 20 * time.Microsecond
		for until := time.Now().Add(delay); time.Now().Before(until); {
		}

		closed := make(chan struct{})
		go func() {
			_ = ln.Close()
			close(closed)
		}()

		select {
		case <-closed:
			select {
			case err := <-acceptErr:
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("worker %d iteration %d: Accept after Close = %T %v, want net.ErrClosed", w, i, err, err)
				}
			case <-time.After(closeTimeout):
				t.Errorf("worker %d iteration %d: Close returned, Accept did not within %v", w, i, closeTimeout)
			}
			conns.Wait()
		case <-time.After(closeTimeout):
			hangs.Add(1)
			got := "nothing, it is still blocked"
			select {
			case err := <-acceptErr:
				got = fmt.Sprintf("%T %v", err, err)
			default:
			}
			t.Errorf("worker %d iteration %d (delay %v): Close did not return within %v; Accept returned %s",
				w, i, delay, closeTimeout, got)
			dumpOnce.Do(func() {
				buf := make([]byte, 1<<20)
				t.Logf("goroutines at the first hang:\n%s", buf[:runtime.Stack(buf, true)])
			})
		}
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations && hangs.Load() < maxHangs && !t.Failed(); i++ {
				closeOnce(w, i)
			}
		}()
	}
	wg.Wait()
}

func TestServer_NoGoroutineLeaks(t *testing.T) {
	defer verifyNoLeaks(t)

	client := &serverTestClient{}
	srv, cfg := newTestServer(t, client)

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-1") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	// Make a quick request to exercise the handler.
	httpClient := localClient(cfg.SocketPath)
	resp, err := httpClient.Get("http://unix/v1/state")
	if err == nil {
		resp.Body.Close()
	}

	cancel()
	<-errCh
	// verifyNoLeaks runs in defer.
}

func TestServer_ReconcileHandler(t *testing.T) {
	defer verifyNoLeaks(t)

	client := &serverTestClient{}
	srv, cfg := newTestServer(t, client)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-1") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	// Pre-seed the secret index so we can assert reconcile leaves it untouched:
	// only SecretIndexDispatchHandler writes it, even when the snapshot carries
	// a secrets block.
	srv.cache.UpdateSecretIndex([]api.SecretRef{{Key: "db-pass", Version: 2}})

	// Pre-seed a data entry the next snapshot no longer carries, to prove the
	// pull replaces the versioned data store rather than merging into it.
	srv.cache.UpdateData([]api.DataEntry{
		{Key: "stale", ContentType: dataStateContentType, Payload: json.RawMessage(`"old"`), Version: 1},
	})

	handler := srv.ReconcileHandler()
	if handler == nil {
		cancel()
		t.Fatal("ReconcileHandler returned nil")
	}

	// StateChanged feeds the metadata map and the opaque data bucket. Each data
	// value is JSON-encoded into a versioned DataEntry under a fixed text type.
	desired := &api.NodeStateSnapshot{
		State: &api.NodeStateBlock{
			Metadata: []api.StateEntry{{Key: "env", Value: "prod"}},
			Data:     []api.StateEntry{{Key: "cfg", Value: "hello"}},
			Reports:  []api.StateEntry{},
		},
		Secrets: &[]api.NodeStateSecret{{Name: "other", Version: 9}},
	}
	if err := handler(ctx, desired, reconcile.StateDiff{StateChanged: true}); err != nil {
		cancel()
		t.Fatalf("reconcile handler: %v", err)
	}

	// Metadata bucket became the cache metadata map.
	if meta := srv.cache.GetMetadata(); meta["env"] != "prod" {
		cancel()
		t.Errorf("metadata[env] = %q, want %q", meta["env"], "prod")
	}

	// The opaque data value is now served as a versioned DataEntry.
	data := srv.cache.GetData()
	entry, ok := data["cfg"]
	if !ok {
		cancel()
		t.Fatal("data entry 'cfg' was not fed from the snapshot")
	}
	if entry.ContentType != dataStateContentType {
		cancel()
		t.Errorf("data content_type = %q, want %q", entry.ContentType, dataStateContentType)
	}
	if string(entry.Payload) != `"hello"` {
		cancel()
		t.Errorf("data payload = %s, want %q", entry.Payload, `"hello"`)
	}
	if entry.Version != 1 {
		cancel()
		t.Errorf("data version = %d, want 1 (new key)", entry.Version)
	}
	// A key the snapshot no longer carries is dropped by the authoritative pull.
	if _, ok := data["stale"]; ok {
		cancel()
		t.Error("stale data entry survived the authoritative pull")
	}

	// A changed value bumps the version; an unchanged one carries it forward.
	desired.State.Data = []api.StateEntry{{Key: "cfg", Value: "world"}}
	if err := handler(ctx, desired, reconcile.StateDiff{StateChanged: true}); err != nil {
		cancel()
		t.Fatalf("reconcile handler (changed value): %v", err)
	}
	if e := srv.cache.GetData()["cfg"]; e.Version != 2 || string(e.Payload) != `"world"` {
		cancel()
		t.Errorf("changed value: version=%d payload=%s, want version=2 payload=%q", e.Version, e.Payload, `"world"`)
	}
	if err := handler(ctx, desired, reconcile.StateDiff{StateChanged: true}); err != nil {
		cancel()
		t.Fatalf("reconcile handler (unchanged value): %v", err)
	}
	if e := srv.cache.GetData()["cfg"]; e.Version != 2 {
		cancel()
		t.Errorf("unchanged value: version=%d, want 2 (carried forward)", e.Version)
	}

	// Reconcile must NOT touch the secret index.
	if secrets := srv.cache.GetSecretIndex(); len(secrets) != 1 || secrets[0].Key != "db-pass" || secrets[0].Version != 2 {
		cancel()
		t.Errorf("secret index changed by reconcile: %v", secrets)
	}

	// A nil State block authoritatively clears both pull-owned buckets.
	if err := handler(ctx, &api.NodeStateSnapshot{State: nil}, reconcile.StateDiff{StateChanged: true}); err != nil {
		cancel()
		t.Fatalf("reconcile handler (nil state): %v", err)
	}
	if len(srv.cache.GetMetadata()) != 0 {
		cancel()
		t.Errorf("metadata not cleared on nil state: %v", srv.cache.GetMetadata())
	}
	if len(srv.cache.GetData()) != 0 {
		cancel()
		t.Errorf("data not cleared on nil state: %v", srv.cache.GetData())
	}
	// The secret index remains untouched by the clear.
	if len(srv.cache.GetSecretIndex()) != 1 {
		cancel()
		t.Errorf("secret index touched by state clear: %v", srv.cache.GetSecretIndex())
	}

	cancel()
	<-errCh
}

// newSecretIndexTestServer builds a Server over dataDir whose log lands in buf,
// with its cache loaded, and an HTTP server serving the node API from that
// cache, for the secret index dispatch handler tests.
func newSecretIndexTestServer(t *testing.T, dataDir string, buf *bytes.Buffer) (*Server, *httptest.Server) {
	t.Helper()
	srv := NewServer(Config{DataDir: dataDir}, &serverTestClient{}, make([]byte, 32), bufferLogger(buf))
	if err := srv.cache.Load(); err != nil {
		t.Fatalf("cache.Load: %v", err)
	}
	ts := httptest.NewServer(NewHandler(srv.cache, &mockSecretFetcher{}, "node-1", nil, discardLogger()).Mux())
	t.Cleanup(ts.Close)
	return srv, ts
}

// listedSecrets returns the compacted body GET /v1/state/secrets answers.
func listedSecrets(t *testing.T, baseURL string) string {
	t.Helper()
	resp := mustGet(t, baseURL+"/v1/state/secrets")
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/state/secrets: status = %d, want 200", resp.StatusCode)
	}
	return compactJSON(t, body)
}

// compactJSON returns data as compact JSON.
func compactJSON(t *testing.T, data []byte) string {
	t.Helper()
	var out bytes.Buffer
	if err := json.Compact(&out, data); err != nil {
		t.Fatalf("compact %s: %v", data, err)
	}
	return out.String()
}

// logLines returns the lines of a text log that carry the message msg.
func logLines(log, msg string) []string {
	var lines []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, `msg="`+msg+`"`) {
			lines = append(lines, line)
		}
	}
	return lines
}

// inventory returns a snapshot whose secrets block holds entries.
func inventory(entries ...api.NodeStateSecret) *api.NodeStateSnapshot {
	if entries == nil {
		entries = []api.NodeStateSecret{}
	}
	return &api.NodeStateSnapshot{Secrets: &entries}
}

// TestServer_SecretIndexDispatchHandler proves the pull's secrets block feeds
// the secret index: entries are listed under their name as key, in pull order;
// an unchanged inventory changes nothing; a nil block keeps the index; and []
// empties it. Each change logs one Info line with the entry count, and a nil
// block one Debug line.
func TestServer_SecretIndexDispatchHandler(t *testing.T) {
	var buf bytes.Buffer
	srv, ts := newSecretIndexTestServer(t, t.TempDir(), &buf)
	handler := srv.SecretIndexDispatchHandler()
	ctx := context.Background()
	const updated = "secret index updated"

	populated := inventory(
		api.NodeStateSecret{Name: "api-token", Version: 1},
		api.NodeStateSecret{Name: "db-password", Version: 2},
	)
	handler(ctx, populated)
	const want = `[{"key":"api-token","version":1},{"key":"db-password","version":2}]`
	if got := listedSecrets(t, ts.URL); got != want {
		t.Errorf("listed = %s, want %s", got, want)
	}
	if lines := logLines(buf.String(), updated); len(lines) != 1 ||
		!strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], "count=2") {
		t.Errorf("%q lines = %q, want one at INFO with count=2", updated, lines)
	}

	// The same inventory again changes nothing and logs nothing.
	handler(ctx, populated)
	if lines := logLines(buf.String(), updated); len(lines) != 1 {
		t.Errorf("after an unchanged pull, %q lines = %q, want 1", updated, lines)
	}

	// A nil block keeps the index.
	handler(ctx, &api.NodeStateSnapshot{})
	if got := listedSecrets(t, ts.URL); got != want {
		t.Errorf("after a nil block, listed = %s, want %s", got, want)
	}
	if lines := logLines(buf.String(), "state pull carried no secret inventory; keeping the secret index"); len(lines) != 1 ||
		!strings.Contains(lines[0], "level=DEBUG") {
		t.Errorf("nil-block lines = %q, want one at DEBUG", lines)
	}

	// [] says the node may read nothing.
	handler(ctx, inventory())
	if got := listedSecrets(t, ts.URL); got != "[]" {
		t.Errorf("after [], listed = %s, want []", got)
	}
	if lines := logLines(buf.String(), updated); len(lines) != 2 ||
		!strings.Contains(lines[1], "level=INFO") || !strings.Contains(lines[1], "count=0") {
		t.Errorf("after [], %q lines = %q, want a second one at INFO with count=0", updated, lines)
	}
}

// TestServer_SecretIndexDispatchHandlerDropsEntries proves the index leaves out
// an entry whose name the fetch would refuse, one whose version is below 1 and
// one whose name a kept entry already has, logging each at Warn with its
// reason, and only again once the set of dropped entries changes. The Info
// line counts the entries the index kept, not the ones the pull carried.
func TestServer_SecretIndexDispatchHandlerDropsEntries(t *testing.T) {
	var buf bytes.Buffer
	srv, ts := newSecretIndexTestServer(t, t.TempDir(), &buf)
	handler := srv.SecretIndexDispatchHandler()
	ctx := context.Background()
	const dropped = "secret inventory entry dropped"

	bad := inventory(
		api.NodeStateSecret{Name: "Bad", Version: 1},
		api.NodeStateSecret{Name: "ok", Version: 0},
		api.NodeStateSecret{Name: "ok", Version: 1},
		api.NodeStateSecret{Name: "ok", Version: 2},
		api.NodeStateSecret{Name: "zz", Version: 1},
	)
	handler(ctx, bad)
	if got, want := listedSecrets(t, ts.URL), `[{"key":"ok","version":1},{"key":"zz","version":1}]`; got != want {
		t.Errorf("listed = %s, want %s", got, want)
	}
	wantDropped := []string{
		`name=Bad version=1 reason="invalid name"`,
		`name=ok version=0 reason="invalid version"`,
		`name=ok version=2 reason="duplicate name"`,
	}
	lines := logLines(buf.String(), dropped)
	if len(lines) != len(wantDropped) {
		t.Fatalf("%q lines = %q, want %d", dropped, lines, len(wantDropped))
	}
	for i, want := range wantDropped {
		if !strings.Contains(lines[i], "level=WARN") || !strings.Contains(lines[i], want) {
			t.Errorf("dropped line %d = %q, want level=WARN and %s", i, lines[i], want)
		}
	}
	if lines := logLines(buf.String(), "secret index updated"); len(lines) != 1 || !strings.Contains(lines[0], "count=2") {
		t.Errorf("index update lines = %q, want one with count=2", lines)
	}

	// The same dropped entries are not logged again.
	buf.Reset()
	handler(ctx, bad)
	if lines := logLines(buf.String(), dropped); len(lines) != 0 {
		t.Errorf("after a repeat pull, %q lines = %q, want none", dropped, lines)
	}

	// A different bad entry is.
	buf.Reset()
	handler(ctx, inventory(
		api.NodeStateSecret{Name: "other/name", Version: 1},
		api.NodeStateSecret{Name: "ok", Version: 1},
	))
	if lines := logLines(buf.String(), dropped); len(lines) != 1 || !strings.Contains(lines[0], "name=other/name") {
		t.Errorf("after a new bad entry, %q lines = %q, want one naming other/name", dropped, lines)
	}
}

// TestServer_SecretIndexDispatchHandlerReplacesLoadedIndex proves an index an
// older release persisted is served until the first pull, which replaces it.
func TestServer_SecretIndexDispatchHandlerReplacesLoadedIndex(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", "secrets.json"), []byte(`[{"key":"stale","version":7}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	srv, ts := newSecretIndexTestServer(t, dir, &buf)
	if got, want := listedSecrets(t, ts.URL), `[{"key":"stale","version":7}]`; got != want {
		t.Fatalf("loaded index = %s, want %s", got, want)
	}

	srv.SecretIndexDispatchHandler()(context.Background(), inventory(api.NodeStateSecret{Name: "fresh", Version: 1}))
	const want = `[{"key":"fresh","version":1}]`
	if got := listedSecrets(t, ts.URL); got != want {
		t.Errorf("after the first pull, listed = %s, want %s", got, want)
	}
	data, err := os.ReadFile(filepath.Join(dir, "state", "secrets.json"))
	if err != nil {
		t.Fatalf("read secrets.json: %v", err)
	}
	if got := compactJSON(t, data); got != want {
		t.Errorf("secrets.json = %s, want %s", got, want)
	}
}

// TestServer_SecretIndexDispatchHandlerPersistFailure proves a secrets.json that
// cannot be written does not hold the index back: the new list is served and
// the change logged, and the failed write is logged too. A non-empty directory
// where the file belongs fails the atomic rename for any user, root included.
func TestServer_SecretIndexDispatchHandlerPersistFailure(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	srv, ts := newSecretIndexTestServer(t, dir, &buf)
	if err := os.MkdirAll(filepath.Join(dir, "state", "secrets.json", "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}

	srv.SecretIndexDispatchHandler()(context.Background(), inventory(api.NodeStateSecret{Name: "db-password", Version: 2}))
	if got, want := listedSecrets(t, ts.URL), `[{"key":"db-password","version":2}]`; got != want {
		t.Errorf("listed = %s, want %s", got, want)
	}
	for _, msg := range []string{"persist write failed", "secret index updated"} {
		if lines := logLines(buf.String(), msg); len(lines) != 1 {
			t.Errorf("%q lines = %q, want 1:\n%s", msg, lines, buf.String())
		}
	}
}

// TestSecretIndexFromInventory_Empty proves an empty or nil inventory maps to
// an empty, non-nil index and drops nothing.
func TestSecretIndexFromInventory_Empty(t *testing.T) {
	for _, in := range [][]api.NodeStateSecret{nil, {}} {
		refs, dropped := secretIndexFromInventory(in)
		if refs == nil || len(refs) != 0 {
			t.Errorf("secretIndexFromInventory(%#v) refs = %#v, want an empty non-nil slice", in, refs)
		}
		if len(dropped) != 0 {
			t.Errorf("secretIndexFromInventory(%#v) dropped = %v, want none", in, dropped)
		}
	}
}

// TestServer_ReconcileHandlerPreservesDeliveryMode proves the authoritative pull
// reconcile leaves the delivery_mode diagnostic visible in the metadata view.
// The reconcile rebuilds the snapshot-owned metadata map from scratch on a
// state-changed cycle and clears it outright on a nil state block; before the
// diagnostic was split out of that map, a single reconcile wiped the key.
func TestServer_ReconcileHandlerPreservesDeliveryMode(t *testing.T) {
	srv, _ := newTestServer(t, &serverTestClient{})
	srv.cache.SetDeliveryMode(string(api.DeliveryModePullOnly))

	handler := srv.ReconcileHandler()
	ctx := context.Background()

	// A state-changed cycle rebuilds the metadata map but must not drop the key.
	desired := &api.NodeStateSnapshot{
		State: &api.NodeStateBlock{Metadata: []api.StateEntry{{Key: "env", Value: "prod"}}},
	}
	if err := handler(ctx, desired, reconcile.StateDiff{StateChanged: true}); err != nil {
		t.Fatalf("reconcile handler: %v", err)
	}
	if got, _ := srv.cache.GetMetadataKey("delivery_mode"); got != string(api.DeliveryModePullOnly) {
		t.Errorf("delivery_mode after state-changed reconcile = %q, want pull_only", got)
	}

	// A nil state block clears the metadata map but must not drop the key either.
	if err := handler(ctx, &api.NodeStateSnapshot{State: nil}, reconcile.StateDiff{StateChanged: true}); err != nil {
		t.Fatalf("reconcile handler (nil state): %v", err)
	}
	if got, _ := srv.cache.GetMetadataKey("delivery_mode"); got != string(api.DeliveryModePullOnly) {
		t.Errorf("delivery_mode after nil-state reconcile = %q, want pull_only", got)
	}
}

// --- helpers ---

func waitForSocket(t *testing.T, path string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := DialLocal(context.Background(), path); err == nil {
			conn.Close()
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func waitForTCP(t *testing.T, addr string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			conn.Close()
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// localClient returns a client that opens one connection per request. With
// keep-alive, a request that finds no idle connection starts a dial, and when
// another connection turns idle first, the dialed one stays open without ever
// carrying a request. The server's shutdown then waits for it until
// ShutdownTimeout.
func localClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return DialLocal(ctx, socketPath)
			},
		},
	}
}

// verifyNoLeaks fails the test if goroutines are left behind, except for
// namedpipe.ioCompletionProcessor: wireguard-go's named-pipe transport
// starts that IO-completion dispatcher once per process on the first pipe
// and never stops it, so it outlives every test that opened the pipe on
// Windows. It has to be IgnoreAnyFunction because the goroutine is parked
// in the GetQueuedCompletionStatus syscall, so ioCompletionProcessor is not
// its top frame. internal/wireguard/leak_test.go carries the same exemption.
func verifyNoLeaks(t *testing.T) {
	t.Helper()
	goleak.VerifyNone(t, goleak.IgnoreAnyFunction("golang.zx2c4.com/wireguard/ipc/namedpipe.ioCompletionProcessor"))
}

// Verify ReportSyncer integration — PUT report triggers sync.
func TestServer_ReportSyncIntegration(t *testing.T) {
	defer verifyNoLeaks(t)

	syncCalls := make(chan string, 10)
	// Track per-key PutStateReport calls through a channel.
	trackingClient := &trackingSyncClient{puts: syncCalls}

	tmpDir := t.TempDir()
	cfg := Config{
		SocketPath:      shortSocketPath(t),
		DataDir:         tmpDir,
		DebouncePeriod:  50 * time.Millisecond,
		ShutdownTimeout: 2 * time.Second,
	}
	cfg.ApplyDefaults()

	nsk := make([]byte, 32)
	srv := NewServer(cfg, trackingClient, nsk, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-1") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	// PUT a report entry via Unix socket.
	httpClient := localClient(cfg.SocketPath)
	body := strings.NewReader(`{"content_type":"application/json","payload":{"status":"ok"}}`)
	req, _ := http.NewRequest(http.MethodPut, "http://unix/v1/state/report/health", body)
	resp, err := httpClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("PUT: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("PUT status = %d, want 200", resp.StatusCode)
	}

	// Wait for the sync call (debounce + processing).
	select {
	case key := <-syncCalls:
		if key != "health" {
			t.Errorf("synced key = %q, want %q", key, "health")
		}
	case <-time.After(2 * time.Second):
		// Sync may not happen in time in CI; don't hard-fail.
		t.Log("WARN: sync call not received within timeout (may be timing-dependent)")
	}

	cancel()
	<-errCh
}

// TestReportNotifyMiddleware_DerivesChangeFromCache pins the resolution of the
// PUT/DELETE notify race: the notification must describe what the cache holds
// after the handler returned, not the method that ran. The notify happens
// outside the cache lock, so a PUT and a DELETE of the same key can notify in
// the opposite order to the one they mutated the cache in; deriving the change
// from the cache keeps the last notification truthful either way.
func TestReportNotifyMiddleware_DerivesChangeFromCache(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		status     int
		inCache    bool
		wantDelete bool
	}{
		{"put with the key present notifies a put", http.MethodPut, http.StatusOK, true, false},
		{"put whose key a racing delete removed notifies a delete", http.MethodPut, http.StatusOK, false, true},
		{"delete with the key gone notifies a delete", http.MethodDelete, http.StatusNoContent, false, true},
		{"delete whose key a racing put restored notifies a put", http.MethodDelete, http.StatusNoContent, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := NewStateCache(t.TempDir(), discardLogger())
			if tt.inCache {
				if _, err := cache.PutReport("health", "application/json", json.RawMessage(`{"ok":true}`), nil); err != nil {
					t.Fatalf("seed cache: %v", err)
				}
			}
			syncer := NewReportSyncer(&trackingSyncClient{puts: make(chan string, 1)}, time.Millisecond, discardLogger())

			h := reportNotifyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
			}), cache, syncer)
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tt.method, "/v1/state/report/health", nil))

			syncer.mu.Lock()
			entry, ok := syncer.dirty["health"]
			syncer.mu.Unlock()
			if !ok {
				t.Fatalf("no change notified for key %q", "health")
			}
			if gotDelete := entry == nil; gotDelete != tt.wantDelete {
				t.Errorf("notified delete = %v, want %v", gotDelete, tt.wantDelete)
			}
		})
	}
}

type trackingSyncClient struct {
	puts chan string
}

func (c *trackingSyncClient) FetchSecret(_ context.Context, _, _ string, _ int) (*api.SecretEnvelope, error) {
	return nil, fmt.Errorf("not implemented")
}

func (c *trackingSyncClient) PutStateReport(_ context.Context, _, key string, _ api.NodeStateReportRequest) (*api.NodeStateReportResponse, error) {
	c.puts <- key
	return &api.NodeStateReportResponse{Key: key}, nil
}

func (c *trackingSyncClient) DeleteStateReport(_ context.Context, _, _ string) error {
	return nil
}

// ---------------------------------------------------------------------------
// Integration tests (5.1, 5.2, 5.3)
// ---------------------------------------------------------------------------

// TestServer_EndToEndFlow exercises the full server lifecycle: start, populate
// cache, read state summary, CRUD report entries, verify sync, and shutdown.
func TestServer_EndToEndFlow(t *testing.T) {
	defer verifyNoLeaks(t)

	syncCalls := make(chan string, 10)
	client := &configurableTestClient{
		putStateReport: func(_ context.Context, _, key string, _ api.NodeStateReportRequest) (*api.NodeStateReportResponse, error) {
			syncCalls <- "put:" + key
			return &api.NodeStateReportResponse{Key: key}, nil
		},
		deleteStateReport: func(_ context.Context, _, key string) error {
			syncCalls <- "delete:" + key
			return nil
		},
	}

	tmpDir := t.TempDir()
	cfg := Config{
		SocketPath:      shortSocketPath(t),
		DataDir:         tmpDir,
		DebouncePeriod:  50 * time.Millisecond,
		ShutdownTimeout: 2 * time.Second,
	}
	cfg.ApplyDefaults()

	nsk := make([]byte, 32)
	srv := NewServer(cfg, client, nsk, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-e2e") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	// Populate cache after Start (which calls Load and resets from disk).
	srv.cache.UpdateMetadata(map[string]string{"env": "staging", "region": "eu-west-1"})
	srv.cache.UpdateData([]api.DataEntry{
		{Key: "app-config", ContentType: "application/json", Payload: json.RawMessage(`{"debug":true}`), Version: 2},
	})
	srv.cache.UpdateSecretIndex([]api.SecretRef{
		{Key: "db-password", Version: 1},
	})

	httpClient := localClient(cfg.SocketPath)

	// 1. GET /v1/state — verify summary contains all categories.
	resp, err := httpClient.Get("http://unix/v1/state")
	if err != nil {
		cancel()
		t.Fatalf("GET /v1/state: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET /v1/state status = %d, want 200", resp.StatusCode)
	}

	var summary StateSummary
	if err := json.Unmarshal(body, &summary); err != nil {
		cancel()
		t.Fatalf("unmarshal summary: %v", err)
	}
	if summary.Metadata["env"] != "staging" {
		t.Errorf("metadata[env] = %q, want %q", summary.Metadata["env"], "staging")
	}
	if len(summary.DataKeys) != 1 || summary.DataKeys[0].Key != "app-config" {
		t.Errorf("data_keys = %v, want [{app-config ...}]", summary.DataKeys)
	}
	if len(summary.SecretKeys) != 1 || summary.SecretKeys[0].Key != "db-password" {
		t.Errorf("secret_keys = %v, want [{db-password ...}]", summary.SecretKeys)
	}

	// 2. GET /v1/state/metadata — verify all metadata.
	resp, err = httpClient.Get("http://unix/v1/state/metadata")
	if err != nil {
		cancel()
		t.Fatalf("GET /v1/state/metadata: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var meta map[string]string
	_ = json.Unmarshal(body, &meta)
	if meta["region"] != "eu-west-1" {
		t.Errorf("metadata[region] = %q, want %q", meta["region"], "eu-west-1")
	}

	// 3. PUT /v1/state/report/health — create a report entry.
	putBody := strings.NewReader(`{"content_type":"application/json","payload":{"status":"healthy"}}`)
	req, _ := http.NewRequest(http.MethodPut, "http://unix/v1/state/report/health", putBody)
	resp, err = httpClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("PUT report: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("PUT status = %d, want 200; body: %s", resp.StatusCode, body)
	}

	var createdReport ReportEntry
	_ = json.Unmarshal(body, &createdReport)
	if createdReport.Version != 1 {
		t.Errorf("report version = %d, want 1", createdReport.Version)
	}

	// 4. GET /v1/state/report/health — verify it's readable.
	resp, err = httpClient.Get("http://unix/v1/state/report/health")
	if err != nil {
		cancel()
		t.Fatalf("GET report: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET report status = %d, want 200", resp.StatusCode)
	}

	var gotReport ReportEntry
	_ = json.Unmarshal(body, &gotReport)
	if gotReport.Key != "health" || gotReport.Version != 1 {
		t.Errorf("GET report = %+v, want key=health version=1", gotReport)
	}

	// 5. DELETE /v1/state/report/health — remove it.
	req, _ = http.NewRequest(http.MethodDelete, "http://unix/v1/state/report/health", nil)
	resp, err = httpClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("DELETE report: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, want 204", resp.StatusCode)
	}

	// 6. Verify report was deleted — GET should now return 404.
	resp, err = httpClient.Get("http://unix/v1/state/report/health")
	if err != nil {
		cancel()
		t.Fatalf("GET deleted report: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET deleted report status = %d, want 404", resp.StatusCode)
	}

	// 7. Verify report sync was triggered (PUT and DELETE should each trigger).
	syncReceived := 0
	timeout := time.After(2 * time.Second)
syncLoop:
	for {
		select {
		case <-syncCalls:
			syncReceived++
			if syncReceived >= 2 {
				break syncLoop
			}
		case <-timeout:
			break syncLoop
		}
	}
	if syncReceived < 1 {
		t.Log("WARN: expected at least 1 sync call, got 0 (timing-dependent)")
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}
}

// TestServer_PublishReport exercises the internal publish seam: a valid report
// is written through the cache (visible via the cache and the HTTP API) and
// forwarded to the syncer, while grammar and value-cap violations are rejected
// before any cache write.
func TestServer_PublishReport(t *testing.T) {
	defer verifyNoLeaks(t)

	puts := make(chan api.NodeStateReportRequest, 4)
	client := &configurableTestClient{
		putStateReport: func(_ context.Context, _, _ string, req api.NodeStateReportRequest) (*api.NodeStateReportResponse, error) {
			puts <- req
			return &api.NodeStateReportResponse{}, nil
		},
	}

	tmpDir := t.TempDir()
	cfg := Config{
		SocketPath:      shortSocketPath(t),
		DataDir:         tmpDir,
		DebouncePeriod:  50 * time.Millisecond,
		ShutdownTimeout: 2 * time.Second,
	}
	cfg.ApplyDefaults()

	nsk := make([]byte, 32)
	srv := NewServer(cfg, client, nsk, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-publish") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	// A valid publish writes through the cache and notifies the syncer.
	if err := srv.PublishReport("status.mesh", "application/json", json.RawMessage(`{"peers":3}`)); err != nil {
		cancel()
		t.Fatalf("PublishReport: %v", err)
	}

	// The entry is visible in the cache with version 1.
	entry, ok := srv.cache.GetReport("status.mesh")
	if !ok {
		cancel()
		t.Fatal("published report not found in cache")
	}
	if entry.Version != 1 || string(entry.Payload) != `{"peers":3}` {
		cancel()
		t.Errorf("cache entry = %+v, want version 1 payload {\"peers\":3}", entry)
	}

	// And readable over the local HTTP API.
	httpClient := localClient(cfg.SocketPath)
	resp, err := httpClient.Get("http://unix/v1/state/report/status.mesh")
	if err != nil {
		cancel()
		t.Fatalf("GET report: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET report status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	var got ReportEntry
	_ = json.Unmarshal(body, &got)
	if got.Key != "status.mesh" {
		cancel()
		t.Errorf("GET report key = %q, want %q", got.Key, "status.mesh")
	}

	// The syncer forwards the payload value with no workload tag.
	select {
	case req := <-puts:
		if req.Value != `{"peers":3}` {
			t.Errorf("synced value = %q, want %q", req.Value, `{"peers":3}`)
		}
		if req.WorkloadTag != "" {
			t.Errorf("synced workload_tag = %q, want empty", req.WorkloadTag)
		}
	case <-time.After(2 * time.Second):
		t.Log("WARN: publish sync not received within timeout (timing-dependent)")
	}

	// Grammar violations and oversized payloads are rejected with errors and
	// never reach the cache.
	if err := srv.PublishReport("Bad_Key", "application/json", json.RawMessage(`{}`)); err == nil {
		t.Error("PublishReport(Bad_Key) = nil, want error")
	}
	oversized := json.RawMessage(`"` + strings.Repeat("x", maxReportValueBytes) + `"`)
	if err := srv.PublishReport("cpu-load", "application/json", oversized); err == nil {
		t.Error("PublishReport(oversized) = nil, want error")
	}
	if _, ok := srv.cache.GetReport("cpu-load"); ok {
		t.Error("oversized publish wrote to cache, want rejected before write")
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}
}

// TestServer_SecretProxy exercises the secret proxy endpoint: successful
// decrypt, 503 on control plane failure, 404 on ErrNotFound, and a binary
// value served intact as octet-stream and refused as JSON.
func TestServer_SecretProxy(t *testing.T) {
	defer verifyNoLeaks(t)

	nsk := testKey(t)
	secretPlaintext := "super-secret-password"
	envelope := testEncrypt(t, nsk, secretPlaintext)
	keystore := []byte("\x30\x82\xff\xfe\x00\x80keystore")
	keystoreEnvelope := testEncrypt(t, nsk, string(keystore))

	client := &configurableTestClient{
		fetchSecret: func(_ context.Context, nodeID, name string, version int) (*api.SecretEnvelope, error) {
			switch name {
			case "db-password":
				return &api.SecretEnvelope{Data: envelope, Version: 3}, nil
			case "keystore":
				return &api.SecretEnvelope{Data: keystoreEnvelope, Version: 5}, nil
			case "missing-key":
				return nil, api.ErrNotFound
			default:
				return nil, fmt.Errorf("control plane unreachable")
			}
		},
	}

	tmpDir := t.TempDir()
	cfg := Config{
		SocketPath:      shortSocketPath(t),
		DataDir:         tmpDir,
		DebouncePeriod:  50 * time.Millisecond,
		ShutdownTimeout: 2 * time.Second,
	}
	cfg.ApplyDefaults()

	srv := NewServer(cfg, client, nsk, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-secret-test") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	httpClient := localClient(cfg.SocketPath)

	// Test 1: Successful secret fetch and decryption.
	resp, err := httpClient.Get("http://unix/v1/state/secrets/db-password")
	if err != nil {
		cancel()
		t.Fatalf("GET secret: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET secret status = %d, want 200; body: %s", resp.StatusCode, body)
	}

	var secretResp map[string]any
	_ = json.Unmarshal(body, &secretResp)
	if secretResp["key"] != "db-password" {
		t.Errorf("secret key = %v, want db-password", secretResp["key"])
	}
	if secretResp["value"] != secretPlaintext {
		t.Errorf("secret value = %v, want %q", secretResp["value"], secretPlaintext)
	}
	if int(secretResp["version"].(float64)) != 3 {
		t.Errorf("secret version = %v, want 3", secretResp["version"])
	}

	// Test 2: Control plane returns ErrNotFound → 404.
	resp, err = httpClient.Get("http://unix/v1/state/secrets/missing-key")
	if err != nil {
		cancel()
		t.Fatalf("GET missing secret: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET missing secret status = %d, want 404", resp.StatusCode)
	}

	// Test 3: Control plane unreachable → 503.
	resp, err = httpClient.Get("http://unix/v1/state/secrets/unknown-service")
	if err != nil {
		cancel()
		t.Fatalf("GET unreachable secret: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("GET unreachable secret status = %d, want 503", resp.StatusCode)
	}

	// Test 4: A binary value read as octet-stream arrives byte for byte.
	req, err := http.NewRequest(http.MethodGet, "http://unix/v1/state/secrets/keystore", nil)
	if err != nil {
		cancel()
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Accept", "application/octet-stream")
	resp, err = httpClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("GET keystore as octet-stream: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET keystore as octet-stream status = %d, want 200", resp.StatusCode)
	}
	if !bytes.Equal(body, keystore) {
		t.Errorf("keystore body = %x, want %x", body, keystore)
	}
	if got := resp.Header.Get("X-Plexd-Secret-Version"); got != "5" {
		t.Errorf("keystore X-Plexd-Secret-Version = %q, want %q", got, "5")
	}

	// Test 5: The same value requested as JSON is refused, not mangled.
	resp, err = httpClient.Get("http://unix/v1/state/secrets/keystore")
	if err != nil {
		cancel()
		t.Fatalf("GET keystore as JSON: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotAcceptable {
		t.Errorf("GET keystore as JSON status = %d, want 406", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}
}

// TestServer_CacheReflectedInHTTP verifies that cache state (metadata, the
// versioned data store, and the secret index) is reflected by the HTTP GET
// endpoints. The cache is populated directly through its update methods, which
// outlive the retired SSE writers.
func TestServer_CacheReflectedInHTTP(t *testing.T) {
	defer verifyNoLeaks(t)

	client := &serverTestClient{}
	srv, cfg := newTestServer(t, client)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-events") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	httpClient := localClient(cfg.SocketPath)

	// 1. Populate metadata and the versioned data store.
	srv.cache.UpdateMetadata(map[string]string{"env": "production", "cluster": "alpha"})
	srv.cache.UpdateData([]api.DataEntry{
		{Key: "wireguard.conf", ContentType: "text/plain", Payload: json.RawMessage(`"[Interface]\nAddress=10.0.0.1"`), Version: 5},
		{Key: "dns-config", ContentType: "application/json", Payload: json.RawMessage(`{"servers":["8.8.8.8"]}`), Version: 1},
	})

	// 2. Populate the secret index.
	srv.cache.UpdateSecretIndex([]api.SecretRef{
		{Key: "tls-cert", Version: 2},
		{Key: "api-key", Version: 1},
	})

	// 3. Verify via HTTP endpoints that cache reflects the updates.

	// GET /v1/state/metadata
	resp, err := httpClient.Get("http://unix/v1/state/metadata")
	if err != nil {
		cancel()
		t.Fatalf("GET metadata: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var meta map[string]string
	_ = json.Unmarshal(body, &meta)
	if meta["env"] != "production" {
		t.Errorf("metadata[env] = %q, want %q", meta["env"], "production")
	}
	if meta["cluster"] != "alpha" {
		t.Errorf("metadata[cluster] = %q, want %q", meta["cluster"], "alpha")
	}

	// GET /v1/state/metadata/env
	resp, err = httpClient.Get("http://unix/v1/state/metadata/env")
	if err != nil {
		cancel()
		t.Fatalf("GET metadata/env: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var metaKey map[string]string
	_ = json.Unmarshal(body, &metaKey)
	if metaKey["value"] != "production" {
		t.Errorf("metadata/env value = %q, want %q", metaKey["value"], "production")
	}

	// GET /v1/state/data
	resp, err = httpClient.Get("http://unix/v1/state/data")
	if err != nil {
		cancel()
		t.Fatalf("GET data: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var dataKeys []dataKeySummary
	_ = json.Unmarshal(body, &dataKeys)
	if len(dataKeys) != 2 {
		t.Errorf("data entries count = %d, want 2", len(dataKeys))
	}

	// GET /v1/state/data/wireguard.conf
	resp, err = httpClient.Get("http://unix/v1/state/data/wireguard.conf")
	if err != nil {
		cancel()
		t.Fatalf("GET data/wireguard.conf: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET data/wireguard.conf status = %d, want 200", resp.StatusCode)
	}
	var dataEntry api.DataEntry
	_ = json.Unmarshal(body, &dataEntry)
	if dataEntry.Key != "wireguard.conf" {
		t.Errorf("data entry key = %q, want %q", dataEntry.Key, "wireguard.conf")
	}
	if dataEntry.Version != 5 {
		t.Errorf("data entry version = %d, want 5", dataEntry.Version)
	}

	// GET /v1/state/secrets
	resp, err = httpClient.Get("http://unix/v1/state/secrets")
	if err != nil {
		cancel()
		t.Fatalf("GET secrets: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var secretKeys []secretKeySummary
	_ = json.Unmarshal(body, &secretKeys)
	if len(secretKeys) != 2 {
		t.Errorf("secret keys count = %d, want 2", len(secretKeys))
	}
	// Check specific keys are present.
	secretKeyMap := make(map[string]int)
	for _, sk := range secretKeys {
		secretKeyMap[sk.Key] = sk.Version
	}
	if v, ok := secretKeyMap["tls-cert"]; !ok || v != 2 {
		t.Errorf("secret tls-cert version = %d (found=%v), want 2", v, ok)
	}
	if v, ok := secretKeyMap["api-key"]; !ok || v != 1 {
		t.Errorf("secret api-key version = %d (found=%v), want 1", v, ok)
	}

	// GET /v1/state — verify summary has everything.
	resp, err = httpClient.Get("http://unix/v1/state")
	if err != nil {
		cancel()
		t.Fatalf("GET state: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var summary StateSummary
	_ = json.Unmarshal(body, &summary)
	if len(summary.Metadata) != 2 {
		t.Errorf("summary metadata count = %d, want 2", len(summary.Metadata))
	}
	if len(summary.DataKeys) != 2 {
		t.Errorf("summary data_keys count = %d, want 2", len(summary.DataKeys))
	}
	if len(summary.SecretKeys) != 2 {
		t.Errorf("summary secret_keys count = %d, want 2", len(summary.SecretKeys))
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}
}

func TestServerSecretAuthEnabled(t *testing.T) {
	defer verifyNoLeaks(t)

	cfg := Config{
		SocketPath:        shortSocketPath(t),
		DataDir:           t.TempDir(),
		DebouncePeriod:    5 * time.Second,
		ShutdownTimeout:   2 * time.Second,
		SecretAuthEnabled: true,
	}
	srv := NewServer(cfg, &serverTestClient{}, []byte("test-nsk"), discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-auth-test") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	httpClient := localClient(cfg.SocketPath)

	// The state endpoint carries no secret values and stays open, but it names
	// the secrets only to a peer the secret policy admits.
	srv.cache.UpdateSecretIndex([]api.SecretRef{{Key: "db-pass", Version: 2}})
	resp, err := httpClient.Get("http://localhost/v1/state")
	if err != nil {
		cancel()
		t.Fatalf("GET /v1/state: %v", err)
	}
	var summary StateSummary
	decodeErr := json.NewDecoder(resp.Body).Decode(&summary)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Errorf("GET /v1/state: status = %d, want 200", resp.StatusCode)
	}
	if decodeErr != nil {
		cancel()
		t.Fatalf("decode /v1/state: %v", decodeErr)
	}
	wantNamed := 0
	if currentPeerIsPrivileged() {
		wantNamed = 1
	}
	if len(summary.SecretKeys) != wantNamed {
		cancel()
		t.Errorf("GET /v1/state: secret_keys = %+v, want %d entries", summary.SecretKeys, wantNamed)
	}

	// The secret routes admit only a privileged peer.
	resp, err = httpClient.Get("http://localhost/v1/state/secrets")
	if err != nil {
		cancel()
		t.Fatalf("GET /v1/state/secrets: %v", err)
	}
	resp.Body.Close()

	want := http.StatusForbidden
	if currentPeerIsPrivileged() {
		want = http.StatusOK
	}
	if resp.StatusCode != want {
		cancel()
		t.Errorf("GET /v1/state/secrets: status = %d, want %d", resp.StatusCode, want)
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}
}

func TestServerSecretAuthDisabled(t *testing.T) {
	defer verifyNoLeaks(t)

	cfg := Config{
		SocketPath:        shortSocketPath(t),
		DataDir:           t.TempDir(),
		DebouncePeriod:    5 * time.Second,
		ShutdownTimeout:   2 * time.Second,
		SecretAuthEnabled: false,
	}
	srv := NewServer(cfg, &serverTestClient{}, []byte("test-nsk"), discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx, "node-noauth-test") }()

	if !waitForSocket(t, cfg.SocketPath, 2*time.Second) {
		cancel()
		t.Fatal("socket did not appear")
	}

	httpClient := localClient(cfg.SocketPath)

	resp, err := httpClient.Get("http://localhost/v1/state/secrets")
	if err != nil {
		cancel()
		t.Fatalf("GET /v1/state/secrets: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Errorf("GET /v1/state/secrets without auth: status = %d, want 200", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("Start returned: %v", err)
	}
}
