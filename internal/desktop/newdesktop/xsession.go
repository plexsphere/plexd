//go:build linux

package newdesktop

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// detailNoDisplay refuses an Xvfb that ended, said nothing or said something
// that is not a display number.
const detailNoDisplay = "Xvfb ended before it offered a display"

// maxDisplayLine bounds what is read from Xvfb's -displayfd: a number and a
// newline.
const maxDisplayLine = 32

// startX starts Xvfb and the program of the X session c names on it.
func (d *Desktop) startX(ctx context.Context, c choice, runtimeDir, userName string) error {
	file, cookie, err := writeAuthority(runtimeDir)
	if err != nil {
		d.logger.Warn("the X authority file could not be written", "error", err)
		return unavailable("the agent cannot write an X authority file into " + runtimeDir)
	}
	d.authority = file
	display, err := d.startXServer(ctx, c.xvfb)
	if err != nil {
		return err
	}
	if err := d.startXSession(ctx, c.session, display, userName); err != nil {
		return err
	}
	d.setup = frame.SetupMessage{Display: frame.DisplayX11, XDisplay: display, XCookie: cookie}
	d.logger.Info("a new desktop started", "session", c.session.name, "display", display)
	return nil
}

// startXServer starts Xvfb with the authority file and returns the number of
// its display. Xvfb picks a free one and writes it to -displayfd once it takes
// clients, which is fd 3 of its own and a pipe of the agent's.
func (d *Desktop) startXServer(ctx context.Context, xvfb string) (int, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("desktop: new desktop: %w", err)
	}
	defer func() { _ = r.Close() }()
	cmd := exec.Command(xvfb, "-displayfd", "3", "-screen", "0", screenSize+"x24", "-nolisten", "tcp", "-noreset", "-auth", d.authority)
	cmd.Env = d.opt.environ
	cmd.ExtraFiles = []*os.File{w}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	_, err = d.spawn("Xvfb", cmd)
	// Xvfb holds the other end now, so the read below ends when it ends.
	_ = w.Close()
	if err != nil {
		d.logger.Warn("Xvfb could not be started", "error", err)
		return 0, unavailable(detailNoDisplay)
	}
	return readDisplay(ctx, r, d.opt.displayWait)
}

// readDisplay reads the display number Xvfb writes to r, for at most wait.
func readDisplay(ctx context.Context, r *os.File, wait time.Duration) (int, error) {
	_ = r.SetReadDeadline(time.Now().Add(wait))
	stop := context.AfterFunc(ctx, func() { _ = r.SetReadDeadline(time.Now()) })
	line, err := bufio.NewReader(io.LimitReader(r, maxDisplayLine)).ReadString('\n')
	stop()
	if ctx.Err() != nil {
		return 0, startError(ctx)
	}
	// Xvfb ends the number with a newline; an end of the pipe after a number
	// counts too.
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return 0, unavailable(detailNoDisplay)
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 0 {
		return 0, unavailable(detailNoDisplay)
	}
	return n, nil
}

// startXSession starts the program of the session on display through a login
// shell, which gives it the user's profile, and returns once it ran for
// sessionSettle. A second session of the same desktop for the same user gives
// up within a second, as XFCE does.
func (d *Desktop) startXSession(ctx context.Context, s xSession, display int, userName string) error {
	cmd := exec.Command(shell, "-lc", "exec "+s.entry.exec)
	pairs := []string{
		"DISPLAY=:" + strconv.Itoa(display),
		"XAUTHORITY=" + d.authority,
		"XDG_SESSION_TYPE=x11",
		"XDG_SESSION_DESKTOP=" + s.name,
		"DESKTOP_SESSION=" + s.name,
	}
	if names := strings.Join(s.entry.desktopNames, ":"); names != "" {
		pairs = append(pairs, "XDG_CURRENT_DESKTOP="+names)
	}
	// A session without DesktopNames gets no XDG_CURRENT_DESKTOP, not the
	// agent's. os/exec keeps the last value of a key, so the pairs win.
	cmd.Env = append(withoutEnv(d.opt.environ, "XDG_CURRENT_DESKTOP"), pairs...)
	// Stdin is /dev/null.
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	p, err := d.spawn("the X session "+s.name, cmd)
	if err != nil {
		d.logger.Warn("the program of the X session could not be started", "session", s.name, "error", err)
		return unavailable(fmt.Sprintf("the X session %q could not be started", s.name))
	}
	settled := time.NewTimer(d.opt.sessionSettle)
	defer settled.Stop()
	select {
	case <-p.waited:
		return unavailable(fmt.Sprintf("the X session %q ended right after its start (%s); user %q may already run it", s.name, p.exit(), userName))
	case <-settled.C:
		return nil
	case <-ctx.Done():
		return startError(ctx)
	}
}

// withoutEnv returns env without the values of key.
func withoutEnv(env []string, key string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); k != key {
			out = append(out, kv)
		}
	}
	return out
}
