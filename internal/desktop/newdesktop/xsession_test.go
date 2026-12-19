//go:build linux

package newdesktop

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// xFixture is a Node with the stand-ins for Xvfb and the program of the X
// session plexdtest.
type xFixture struct {
	standIns   *standIns
	runtimeDir string
	opt        options
}

// newXFixture makes the fixture. xvfb and session are what the stand-ins do,
// and vars are added to the agent's environment.
func newXFixture(t *testing.T, xvfb, session string, vars ...string) *xFixture {
	t.Helper()
	s := newStandIns(t)
	data := t.TempDir()
	writeXSession(t, data, "plexdtest", "[Desktop Entry]\nName=plexd test\nExec="+s.path(standInSession)+" --run\nDesktopNames=XFCE;Test;\n")
	runtimeDir := t.TempDir()
	environ := s.environ(append([]string{
		"XDG_RUNTIME_DIR=" + runtimeDir,
		"XDG_DATA_DIRS=" + data,
		xvfbEnv + "=" + xvfb,
		sessionEnv + "=" + session,
	}, vars...)...)
	return &xFixture{
		standIns:   s,
		runtimeDir: runtimeDir,
		opt:        testOptions(t, environ, map[string]string{"Xvfb": s.path(standInXvfb)}),
	}
}

// authorityFiles returns the files in the runtime directory.
func (f *xFixture) authorityFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// expectDone waits for the desktop to end on its own and checks why.
func expectDone(t *testing.T, d *Desktop, want string) {
	t.Helper()
	select {
	case <-d.Done():
	case <-time.After(time.Minute):
		t.Fatal("the desktop did not end")
	}
	if err := d.Err(); err == nil || err.Error() != want {
		t.Errorf("Err = %v, want %s", err, want)
	}
}

// An X session starts on an Xvfb of its own with an authority file only the
// user can read, and the desktop ends with the X server or the session's
// program and says which.
func TestStartX(t *testing.T) {
	for _, tc := range []struct {
		name string
		// end is the stand-in the test ends with SIGTERM, and want the Err.
		end, want string
	}{
		{"the X session ends", standInSession, "the X session plexdtest ended (status 0)"},
		{"Xvfb ends", standInXvfb, "Xvfb ended (status 1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The agent's own variables do not reach the session.
			f := newXFixture(t, "display", "stay", "DISPLAY=:99", "XDG_CURRENT_DESKTOP=agent", "XDG_SESSION_TYPE=tty")
			d, err := start(t.Context(), "plexdtest", slog.New(slog.DiscardHandler), f.opt)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			if d.Err() != nil {
				t.Errorf("Err = %v before the desktop ended", d.Err())
			}

			files := f.authorityFiles(t)
			if len(files) != 1 {
				t.Fatalf("the runtime directory holds %q, want one authority file", files)
			}
			authority := filepath.Join(f.runtimeDir, files[0])
			info, err := os.Stat(authority)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode() != 0o600 {
				t.Errorf("the authority file has the mode %v, want -rw-------", info.Mode())
			}
			data, err := os.ReadFile(authority)
			if err != nil {
				t.Fatal(err)
			}
			setup := d.Setup()
			if setup.Display != frame.DisplayX11 || setup.XDisplay != standInDisplay || len(setup.XCookie) != 16 ||
				!bytes.Equal(data, authorityEntry(setup.XCookie)) || setup.Desktop != "" || setup.Session != "" {
				t.Errorf("Setup = %+v with the authority file % x, want display %d with the file's cookie", setup, data, standInDisplay)
			}

			xvfb := f.standIns.await(t, standInXvfb)
			wantArgs := []string{"-displayfd", "3", "-screen", "0", "1920x1080x24", "-nolisten", "tcp", "-noreset", "-auth", authority}
			if !slices.Equal(xvfb.Args, wantArgs) {
				t.Errorf("Xvfb runs with %q, want %q", xvfb.Args, wantArgs)
			}
			session := f.standIns.await(t, standInSession)
			if !slices.Equal(session.Args, []string{"--run"}) {
				t.Errorf("the session's program runs with %q, want --run", session.Args)
			}
			wantEnv := map[string]string{
				"DISPLAY":             ":" + strconv.Itoa(standInDisplay),
				"XAUTHORITY":          authority,
				"XDG_SESSION_TYPE":    "x11",
				"XDG_SESSION_DESKTOP": "plexdtest",
				"DESKTOP_SESSION":     "plexdtest",
				"XDG_CURRENT_DESKTOP": "XFCE:Test",
			}
			if !reflect.DeepEqual(session.Env, wantEnv) {
				t.Errorf("the session's program has the environment %v, want %v", session.Env, wantEnv)
			}
			if session.Stdin != os.DevNull {
				t.Errorf("the session's program reads %s, want %s", session.Stdin, os.DevNull)
			}

			ended := xvfb
			if tc.end == standInSession {
				ended = session
			}
			if err := syscall.Kill(ended.PID, syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			expectDone(t, d, tc.want)

			if err := d.Close(); err != nil {
				t.Errorf("Close = %v", err)
			}
			if files := f.authorityFiles(t); len(files) != 0 {
				t.Errorf("after Close the runtime directory holds %q, want nothing", files)
			}
			f.standIns.expectGone(t, standInXvfb)
			f.standIns.expectGone(t, standInSession)
			if err := d.Close(); err != nil {
				t.Errorf("a second Close = %v", err)
			}
		})
	}
}

// A session without DesktopNames gets no XDG_CURRENT_DESKTOP, not even the
// agent's.
func TestStartX_NoDesktopNames(t *testing.T) {
	f := newXFixture(t, "display", "stay", "XDG_CURRENT_DESKTOP=agent")
	data := t.TempDir()
	writeXSession(t, data, "bare", "[Desktop Entry]\nExec="+f.standIns.path(standInSession)+"\n")
	f.opt.environ = append(withoutEnv(f.opt.environ, "XDG_DATA_DIRS"), "XDG_DATA_DIRS="+data)
	d, err := start(t.Context(), "bare", slog.New(slog.DiscardHandler), f.opt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	session := f.standIns.await(t, standInSession)
	if value, ok := session.Env["XDG_CURRENT_DESKTOP"]; ok {
		t.Errorf("the session's program has XDG_CURRENT_DESKTOP=%s, want none", value)
	}
	if session.Env["XDG_SESSION_DESKTOP"] != "bare" || session.Env["DESKTOP_SESSION"] != "bare" {
		t.Errorf("the session's program has the environment %v, want the session bare", session.Env)
	}
}

// A start that its context ends is no refusal: the agent was told to stop. What
// it started is gone.
func TestStartX_Canceled(t *testing.T) {
	f := newXFixture(t, "silent", "stay")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The context ends once Xvfb runs, or after a minute.
	go func() {
		defer cancel()
		for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(f.standIns.records, standInXvfb)); err == nil {
				return
			}
		}
	}()
	d, err := start(ctx, "plexdtest", slog.New(slog.DiscardHandler), f.opt)
	if d != nil {
		_ = d.Close()
		t.Fatal("a desktop started")
	}
	if decline := (*desktop.DeclineError)(nil); errors.As(err, &decline) || !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the end of the context", err)
	}
	if files := f.authorityFiles(t); len(files) != 0 {
		t.Errorf("after the end of the start the runtime directory holds %q, want nothing", files)
	}
	f.standIns.expectGone(t, standInXvfb)
	if _, ok := f.standIns.recorded(t, standInSession); ok {
		t.Error("the session's program ran without a display")
	}
}

func TestStartX_Failures(t *testing.T) {
	for _, tc := range []struct {
		name          string
		xvfb, session string
		// short makes the waits for the display and for the session short.
		short  bool
		detail string
		// started are the stand-ins that ran, and wrote a record.
		started []string
	}{
		{name: "Xvfb ends before it offers a display", xvfb: "exit", session: "stay",
			detail: "Xvfb ended before it offered a display", started: []string{standInXvfb}},
		{name: "Xvfb stays silent", xvfb: "silent", session: "stay", short: true,
			detail: "Xvfb ended before it offered a display"},
		{name: "Xvfb writes x", xvfb: "x", session: "stay",
			detail: "Xvfb ended before it offered a display", started: []string{standInXvfb}},
		{name: "the session's program ends right after its start", xvfb: "display", session: "exit",
			detail:  `the X session "plexdtest" ended right after its start (status 3); user "alice" may already run it`,
			started: []string{standInXvfb, standInSession}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newXFixture(t, tc.xvfb, tc.session)
			// The stand-ins end at once or never: a wait that is to pass is
			// short, and one that is not is long, so a loaded host cannot turn
			// one case into another.
			f.opt.sessionSettle = time.Minute
			if tc.short {
				f.opt.displayWait = 300 * time.Millisecond
			}
			d, err := start(t.Context(), "plexdtest", slog.New(slog.DiscardHandler), f.opt)
			if d != nil {
				_ = d.Close()
				t.Fatal("a desktop started")
			}
			expectDecline(t, err, tc.detail)
			if files := f.authorityFiles(t); len(files) != 0 {
				t.Errorf("after the refusal the runtime directory holds %q, want nothing", files)
			}
			for _, name := range tc.started {
				f.standIns.await(t, name)
			}
			if !slices.Contains(tc.started, standInSession) {
				if _, ok := f.standIns.recorded(t, standInSession); ok {
					t.Error("the session's program ran without a display")
				}
			}
			f.standIns.expectGone(t, standInXvfb)
			f.standIns.expectGone(t, standInSession)
		})
	}
}
