//go:build linux

package newdesktop

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
)

// The desktop entries of the X sessions TestChoose installs.
const (
	xfceEntry = "[Desktop Entry]\nName=Xfce Session\nComment=Use this session to run Xfce as your desktop environment\n" +
		"Exec=startxfce4\nTryExec=startxfce4\nIcon=\nType=Application\nDesktopNames=XFCE\nKeywords=xfce;wm;windowmanager;window;manager;\n"
	openboxEntry   = "[Desktop Entry]\nName=Openbox\nExec=/usr/bin/openbox-session\nTryExec=/usr/bin/openbox-session\nType=Application\n"
	hiddenEntry    = "[Desktop Entry]\nName=Hidden\nExec=startxfce4\nHidden=true\n"
	noDisplayEntry = "[Desktop Entry]\nName=Not shown\nExec=startxfce4\nNoDisplay=true\n"
	noExecEntry    = "[Desktop Entry]\nName=Nothing to run\nTryExec=startxfce4\n"
	tryExecEntry   = "[Desktop Entry]\nName=Not installed\nExec=startkde\nTryExec=startkde\n"
	gnomeXorgEntry = "[Desktop Entry]\nName=GNOME on Xorg\nExec=gnome-session\nTryExec=gnome-session\nDesktopNames=GNOME\n"
	// Ubuntu writes its list with a colon.
	ubuntuXorgEntry = "[Desktop Entry]\nName=Ubuntu on Xorg\nExec=env GNOME_SHELL_SESSION_MODE=ubuntu /usr/bin/gnome-session --session=ubuntu\n" +
		"TryExec=/usr/bin/gnome-shell\nDesktopNames=ubuntu:GNOME\n"
	// lightdmEntry is /usr/share/xsessions/lightdm-xsession.desktop of
	// Debian 13's lightdm 1.32.0-6+deb13u1.
	lightdmEntry = "[Desktop Entry]\nVersion=1.0\nName=Default Xsession\nExec=default\nIcon=\nType=Application\n"
)

// chooseCase is one row of TestChoose: what the Node has, and what a start
// with session chooses or the detail of its refusal.
type chooseCase struct {
	name    string
	session string
	// dataDirs are the directories of XDG_DATA_DIRS in order, each the desktop
	// entries of its xsessions directory by name; a nil one has no xsessions
	// directory at all.
	dataDirs []map[string]string
	// programs are on the agent's PATH.
	programs []string

	// wantSession and wantExec are the X session chosen, wantGNOME is GNOME
	// Shell, and wantDetail is the refusal.
	wantSession, wantExec string
	wantGNOME             bool
	wantDetail            string
}

// The paths at which the programs of TestChoose are found.
var choosePrograms = map[string]string{
	"Xvfb":                     "/usr/bin/Xvfb",
	"gnome-shell":              "/usr/bin/gnome-shell",
	"startxfce4":               "/usr/bin/startxfce4",
	"/usr/bin/openbox-session": "/usr/bin/openbox-session",
	"gnome-session":            "/usr/bin/gnome-session",
	"/usr/bin/gnome-shell":     "/usr/bin/gnome-shell",
}

func TestChoose(t *testing.T) {
	all := []string{"Xvfb", "gnome-shell", "startxfce4", "/usr/bin/openbox-session", "gnome-session", "/usr/bin/gnome-shell"}
	without := func(name string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(p string) bool { return p == name })
	}
	sessions := func(entries ...string) map[string]string {
		m := map[string]string{}
		for i := 0; i < len(entries); i += 2 {
			m[entries[i]] = entries[i+1]
		}
		return m
	}
	xfceAndOpenbox := []map[string]string{sessions("xfce", xfceEntry, "openbox", openboxEntry)}
	nothing := "this Node has no desktop to start: it needs Xvfb and an X session, or GNOME Shell"

	for _, tc := range []chooseCase{
		// auto
		{name: "auto with Xvfb and two usable sessions takes the first by name", session: "auto",
			dataDirs: xfceAndOpenbox, programs: all, wantSession: "openbox", wantExec: "/usr/bin/openbox-session"},
		{name: "an empty session is auto", session: "",
			dataDirs: xfceAndOpenbox, programs: all, wantSession: "openbox", wantExec: "/usr/bin/openbox-session"},
		{name: "auto without Xvfb takes GNOME Shell", session: "auto",
			dataDirs: xfceAndOpenbox, programs: without("Xvfb"), wantGNOME: true},
		{name: "auto with neither declines", session: "auto",
			dataDirs: xfceAndOpenbox, programs: []string{"startxfce4", "/usr/bin/openbox-session"}, wantDetail: nothing},
		{name: "auto with Xvfb and no usable session takes GNOME Shell", session: "auto",
			dataDirs: []map[string]string{sessions("xfce", hiddenEntry)}, programs: all, wantGNOME: true},
		{name: "auto with Xvfb, no usable session and no GNOME Shell declines", session: "auto",
			dataDirs: []map[string]string{sessions("xfce", hiddenEntry)}, programs: without("gnome-shell"), wantDetail: nothing},
		{name: "auto skips a hidden session", session: "auto",
			dataDirs: []map[string]string{sessions("a-hidden", hiddenEntry, "xfce", xfceEntry)}, programs: all,
			wantSession: "xfce", wantExec: "startxfce4"},
		{name: "auto skips a session not to display", session: "auto",
			dataDirs: []map[string]string{sessions("a-not-shown", noDisplayEntry, "xfce", xfceEntry)}, programs: all,
			wantSession: "xfce", wantExec: "startxfce4"},
		{name: "auto skips a session without Exec", session: "auto",
			dataDirs: []map[string]string{sessions("a-nothing", noExecEntry, "xfce", xfceEntry)}, programs: all,
			wantSession: "xfce", wantExec: "startxfce4"},
		{name: "auto skips a session whose TryExec is missing", session: "auto",
			dataDirs: []map[string]string{sessions("a-kde", tryExecEntry, "xfce", xfceEntry)}, programs: all,
			wantSession: "xfce", wantExec: "startxfce4"},
		{name: "auto skips a display manager's default session", session: "auto",
			dataDirs: []map[string]string{sessions("lightdm-xsession", lightdmEntry, "xfce", xfceEntry)}, programs: all,
			wantSession: "xfce", wantExec: "startxfce4"},
		{name: "auto skips a session with GNOME in DesktopNames", session: "auto",
			dataDirs: []map[string]string{sessions("gnome-xorg", gnomeXorgEntry, "ubuntu-xorg", ubuntuXorgEntry, "xfce", xfceEntry)}, programs: all,
			wantSession: "xfce", wantExec: "startxfce4"},
		{name: "a file that is no desktop entry is skipped", session: "auto",
			dataDirs: []map[string]string{sessions("a-readme", "Exec=startxfce4\n", "xfce", xfceEntry)}, programs: all,
			wantSession: "xfce", wantExec: "startxfce4"},
		{name: "the first XDG_DATA_DIRS directory wins", session: "auto",
			dataDirs: []map[string]string{
				sessions("xfce", strings.Replace(xfceEntry, "Exec=startxfce4", "Exec=startxfce4 --first", 1)),
				sessions("xfce", strings.Replace(xfceEntry, "Exec=startxfce4", "Exec=startxfce4 --second", 1)),
			},
			programs: all, wantSession: "xfce", wantExec: "startxfce4 --first"},
		{name: "a hidden session of the first directory hides the second's", session: "xfce",
			dataDirs: []map[string]string{sessions("xfce", hiddenEntry), sessions("xfce", xfceEntry)},
			programs: all, wantDetail: `the X session "xfce" is not installed`},
		{name: "a session of a later directory counts", session: "auto",
			dataDirs: []map[string]string{nil, sessions(), sessions("xfce", xfceEntry)}, programs: all,
			wantSession: "xfce", wantExec: "startxfce4"},
		{name: "an empty xsessions directory has no session", session: "auto",
			dataDirs: []map[string]string{sessions()}, programs: without("gnome-shell"), wantDetail: nothing},
		{name: "a missing xsessions directory has no session", session: "auto",
			dataDirs: []map[string]string{nil}, programs: without("gnome-shell"), wantDetail: nothing},

		// a named X session
		{name: "a named session takes that session", session: "xfce",
			dataDirs: xfceAndOpenbox, programs: all, wantSession: "xfce", wantExec: "startxfce4"},
		{name: "a named session without a file is not installed", session: "kde",
			dataDirs: xfceAndOpenbox, programs: all, wantDetail: `the X session "kde" is not installed`},
		{name: "a hidden named session is not installed", session: "xfce",
			dataDirs: []map[string]string{sessions("xfce", hiddenEntry)}, programs: all, wantDetail: `the X session "xfce" is not installed`},
		{name: "a named session not to display is not installed", session: "xfce",
			dataDirs: []map[string]string{sessions("xfce", noDisplayEntry)}, programs: all, wantDetail: `the X session "xfce" is not installed`},
		{name: "a named session without Exec is not installed", session: "xfce",
			dataDirs: []map[string]string{sessions("xfce", noExecEntry)}, programs: all, wantDetail: `the X session "xfce" is not installed`},
		{name: "a named session whose TryExec is missing is not installed", session: "kde",
			dataDirs: []map[string]string{sessions("kde", tryExecEntry)}, programs: all, wantDetail: `the X session "kde" is not installed`},
		{name: "a named display manager's default session is not installed", session: "lightdm-xsession",
			dataDirs: []map[string]string{sessions("lightdm-xsession", lightdmEntry)}, programs: all,
			wantDetail: `the X session "lightdm-xsession" is not installed`},
		{name: "a named session in an empty xsessions directory is not installed", session: "xfce",
			dataDirs: []map[string]string{sessions()}, programs: all, wantDetail: `the X session "xfce" is not installed`},
		{name: "a named session without an xsessions directory is not installed", session: "xfce",
			dataDirs: []map[string]string{nil}, programs: all, wantDetail: `the X session "xfce" is not installed`},
		{name: "a name that is a path is not installed", session: "../xsessions/xfce",
			dataDirs: xfceAndOpenbox, programs: all, wantDetail: `the X session "../xsessions/xfce" is not installed`},
		{name: "a name with a space is not installed", session: "xfce session",
			dataDirs: xfceAndOpenbox, programs: all, wantDetail: `the X session "xfce session" is not installed`},
		{name: "a named session with GNOME in DesktopNames starts GNOME", session: "gnome-xorg",
			dataDirs: []map[string]string{sessions("gnome-xorg", gnomeXorgEntry)}, programs: all,
			wantDetail: `the X session "gnome-xorg" starts GNOME; set tunnel.new_desktop_session to gnome`},
		{name: "a named session with ubuntu:GNOME in DesktopNames starts GNOME", session: "ubuntu-xorg",
			dataDirs: []map[string]string{sessions("ubuntu-xorg", ubuntuXorgEntry)}, programs: all,
			wantDetail: `the X session "ubuntu-xorg" starts GNOME; set tunnel.new_desktop_session to gnome`},
		{name: "a named session without Xvfb declines", session: "xfce",
			dataDirs: xfceAndOpenbox, programs: without("Xvfb"), wantDetail: "Xvfb is not installed"},

		// gnome
		{name: "gnome takes GNOME Shell", session: "gnome",
			dataDirs: xfceAndOpenbox, programs: all, wantGNOME: true},
		{name: "gnome without gnome-shell declines", session: "gnome",
			dataDirs: xfceAndOpenbox, programs: without("gnome-shell"), wantDetail: "GNOME Shell is not installed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dirs []string
			for i, entries := range tc.dataDirs {
				dir := filepath.Join(t.TempDir(), "share"+strconv.Itoa(i))
				dirs = append(dirs, dir)
				if entries == nil {
					continue
				}
				if err := os.MkdirAll(filepath.Join(dir, "xsessions"), 0o700); err != nil {
					t.Fatal(err)
				}
				for name, entry := range entries {
					writeXSession(t, dir, name, entry)
				}
			}
			programs := map[string]string{}
			for _, p := range tc.programs {
				programs[p] = choosePrograms[p]
			}
			opt := testOptions(t, []string{"XDG_DATA_DIRS=" + strings.Join(dirs, ":")}, programs)

			c, err := choose(tc.session, opt)
			if tc.wantDetail != "" {
				expectDecline(t, err, tc.wantDetail)
				return
			}
			if err != nil {
				t.Fatalf("choose(%q) = %v", tc.session, err)
			}
			if tc.wantGNOME {
				if c.gnomeShell != "/usr/bin/gnome-shell" || c.xvfb != "" {
					t.Errorf("choose(%q) = %+v, want GNOME Shell", tc.session, c)
				}
				return
			}
			if c.gnomeShell != "" || c.xvfb != "/usr/bin/Xvfb" || c.session.name != tc.wantSession || c.session.entry.exec != tc.wantExec {
				t.Errorf("choose(%q) = %+v, want the X session %s running %q on /usr/bin/Xvfb", tc.session, c, tc.wantSession, tc.wantExec)
			}
		})
	}

	// The last row of the table: without a logind session nothing is chosen.
	t.Run("without XDG_RUNTIME_DIR the start declines", func(t *testing.T) {
		data := t.TempDir()
		writeXSession(t, data, "xfce", xfceEntry)
		for _, runtimeDir := range []string{"", filepath.Join(t.TempDir(), "missing"), "run/user/1000", "unset"} {
			environ := []string{"XDG_DATA_DIRS=" + data}
			if runtimeDir != "unset" {
				environ = append(environ, "XDG_RUNTIME_DIR="+runtimeDir)
			}
			opt := testOptions(t, environ, choosePrograms)
			d, err := start(t.Context(), "xfce", slog.New(slog.DiscardHandler), opt)
			if d != nil {
				t.Fatalf("XDG_RUNTIME_DIR %q: a desktop started", runtimeDir)
			}
			expectDecline(t, err, `PAM's login service opened no logind session for user "alice"`)
		}
	})
}

// expectDecline fails unless err is a refusal of a new desktop with detail.
func expectDecline(t *testing.T, err error, detail string) {
	t.Helper()
	decline := (*desktop.DeclineError)(nil)
	if !errors.As(err, &decline) || decline.Reason != api.DesktopDeclineNewDesktopUnavailable || decline.Detail != detail {
		t.Fatalf("err = %v, want the decline %s: %s", err, api.DesktopDeclineNewDesktopUnavailable, detail)
	}
}

func TestDataDirs(t *testing.T) {
	for _, tc := range []struct {
		environ []string
		want    []string
	}{
		{nil, []string{"/usr/local/share", "/usr/share"}},
		{[]string{"XDG_DATA_DIRS="}, []string{"/usr/local/share", "/usr/share"}},
		{[]string{"XDG_DATA_DIRS=/usr/share/xfce4:/usr/share"}, []string{"/usr/share/xfce4", "/usr/share"}},
		{[]string{"XDG_DATA_DIRS=/a::share:/b"}, []string{"/a", "/b"}},
	} {
		if got := dataDirs(options{environ: tc.environ}); !slices.Equal(got, tc.want) {
			t.Errorf("dataDirs with %q = %q, want %q", tc.environ, got, tc.want)
		}
	}
}
