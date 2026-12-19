//go:build linux

package newdesktop

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The values of tunnel.new_desktop_session that name no X session.
const (
	sessionAuto  = "auto"
	sessionGNOME = "gnome"
)

// The details of the refusals that do not depend on a name.
const (
	detailNothingToStart = "this Node has no desktop to start: it needs Xvfb and an X session, or GNOME Shell"
	detailNoXvfb         = "Xvfb is not installed"
	detailNoGNOMEShell   = "GNOME Shell is not installed"
)

// defaultDataDirs is XDG_DATA_DIRS when the variable is unset or empty, as the
// XDG Base Directory Specification says.
const defaultDataDirs = "/usr/local/share:/usr/share"

// xSessionName is a name tunnel.new_desktop_session accepts for an X session.
// The session helper reads the configuration without checking it, so the agent
// checks the name again before it becomes part of a path.
var xSessionName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// maxEntryBytes bounds what is read of a desktop entry. One of an X session
// holds a few hundred bytes.
const maxEntryBytes = 64 << 10

// choice is the desktop a start chose: GNOME Shell when gnomeShell is set, an
// X session on Xvfb otherwise.
type choice struct {
	gnomeShell string
	xvfb       string
	session    xSession
}

// xSession is an X session as a desktop entry in an xsessions directory
// describes it. name is the file's name without .desktop.
type xSession struct {
	name  string
	entry sessionEntry
}

// execDefault is the Exec of a display manager's entry for the default session
// of the distribution's Xsession wrapper. It names no program.
const execDefault = "default"

// runnable reports whether the session can run: it has a program, it is not
// hidden, and the program its TryExec names is there.
func (s xSession) runnable(opt options) bool {
	e := s.entry
	// DECISION: an Exec of default counts as none. Debian's lightdm
	// installs lightdm-xsession.desktop with Exec=default and no TryExec,
	// which lightdm hands to the distribution's Xsession wrapper; plexd
	// does not run the wrapper, and `exec default` in a shell ends at once
	// with status 127. The entry sorts before most sessions, so auto would
	// take it on every Node with lightdm.
	if e.exec == "" || e.exec == execDefault || e.hidden || e.noDisplay {
		return false
	}
	if e.tryExec != "" {
		if _, err := opt.lookPath(e.tryExec); err != nil {
			return false
		}
	}
	return true
}

// startsGNOME reports whether the session is GNOME's, which runs GNOME Shell
// as an X11 compositor and is started as GNOME Shell instead.
func (s xSession) startsGNOME() bool {
	for _, item := range s.entry.desktopNames {
		// Ubuntu writes the list of its sessions as XDG_CURRENT_DESKTOP
		// holds it, ubuntu:GNOME, which the specification reads as one name.
		for name := range strings.SplitSeq(item, ":") {
			if strings.EqualFold(name, "GNOME") {
				return true
			}
		}
	}
	return false
}

// choose chooses the desktop session names.
func choose(session string, opt options) (choice, error) {
	switch session {
	case "", sessionAuto:
		return chooseAuto(opt)
	case sessionGNOME:
		shell, err := opt.lookPath("gnome-shell")
		if err != nil {
			return choice{}, unavailable(detailNoGNOMEShell)
		}
		return choice{gnomeShell: shell}, nil
	}
	return chooseXSession(session, opt)
}

// chooseAuto takes the first X session by name that can run and is not GNOME's
// when Xvfb is there, and GNOME Shell otherwise.
func chooseAuto(opt options) (choice, error) {
	if xvfb, err := opt.lookPath("Xvfb"); err == nil {
		for _, s := range xSessions(opt) {
			if s.runnable(opt) && !s.startsGNOME() {
				return choice{xvfb: xvfb, session: s}, nil
			}
		}
	}
	if shell, err := opt.lookPath("gnome-shell"); err == nil {
		return choice{gnomeShell: shell}, nil
	}
	return choice{}, unavailable(detailNothingToStart)
}

// chooseXSession takes the X session name, and nothing else.
func chooseXSession(name string, opt options) (choice, error) {
	notInstalled := unavailable(fmt.Sprintf("the X session %q is not installed", name))
	if !xSessionName.MatchString(name) {
		return choice{}, notInstalled
	}
	sessions := xSessions(opt)
	i := slices.IndexFunc(sessions, func(s xSession) bool { return s.name == name })
	if i < 0 || !sessions[i].runnable(opt) {
		return choice{}, notInstalled
	}
	s := sessions[i]
	if s.startsGNOME() {
		return choice{}, unavailable(fmt.Sprintf("the X session %q starts GNOME; set tunnel.new_desktop_session to gnome", name))
	}
	xvfb, err := opt.lookPath("Xvfb")
	if err != nil {
		return choice{}, unavailable(detailNoXvfb)
	}
	return choice{xvfb: xvfb, session: s}, nil
}

// dataDirs returns the directories of XDG_DATA_DIRS in their order. A relative
// one is ignored, as the specification says.
func dataDirs(opt options) []string {
	value := opt.getenv("XDG_DATA_DIRS")
	if value == "" {
		value = defaultDataDirs
	}
	var dirs []string
	for dir := range strings.SplitSeq(value, ":") {
		if filepath.IsAbs(dir) {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// xSessions returns the X sessions of every xsessions directory, sorted by
// name. A name is the session of the first directory that has it, whether it
// can run or not. A directory that is missing or cannot be read has none.
func xSessions(opt options) []xSession {
	var sessions []xSession
	seen := map[string]bool{}
	for _, dir := range dataDirs(opt) {
		dir = filepath.Join(dir, "xsessions")
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name, ok := strings.CutSuffix(entry.Name(), ".desktop")
			if !ok || name == "" || entry.IsDir() || seen[name] {
				continue
			}
			seen[name] = true
			sessions = append(sessions, xSession{name: name, entry: readSession(filepath.Join(dir, entry.Name()))})
		}
	}
	slices.SortFunc(sessions, func(a, b xSession) int { return strings.Compare(a.name, b.name) })
	return sessions
}

// readSession reads a desktop entry. One that cannot be read describes a
// session that cannot run.
func readSession(path string) sessionEntry {
	f, err := os.Open(path)
	if err != nil {
		return sessionEntry{}
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxEntryBytes))
	if err != nil {
		return sessionEntry{}
	}
	return parseSession(data)
}
