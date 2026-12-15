package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// browserSpec is one browser browse runs: its name, one of browserNames,
// and its binary, for Safari the safaridriver binary.
type browserSpec struct {
	Name string
	Path string
}

// browserProcess is a started browser.
type browserProcess interface {
	// Stop kills the browser and every process it started, waits for
	// them and removes the profile.
	Stop() error
}

// browserLauncher starts a browser with the page at pageURL and a fresh
// profile; the browser's output goes to log.
type browserLauncher func(b browserSpec, pageURL string, log io.Writer) (browserProcess, error)

// launchBrowser starts the browsers of browse. Tests replace it with a
// stand-in that speaks the page's protocol.
var launchBrowser browserLauncher = startBrowser

const (
	// browserStopWait bounds the wait for a killed browser's processes.
	browserStopWait = 10 * time.Second
	// safariStartWait bounds the wait for safaridriver to listen and for
	// each of its WebDriver calls but the last.
	safariStartWait = 60 * time.Second
)

// startBrowser starts Chrome, Edge or Firefox from the command line with a
// fresh profile and the page's URL, and Safari through safaridriver.
func startBrowser(b browserSpec, pageURL string, log io.Writer) (browserProcess, error) {
	if b.Name == "safari" {
		return startSafari(b.Path, pageURL, log)
	}
	profile, err := os.MkdirTemp("", "desktop-encoder-lab-"+b.Name+"-")
	if err != nil {
		return nil, err
	}
	var args []string
	switch b.Name {
	case "chrome", "edge":
		args = []string{"--headless=new", "--no-first-run", "--user-data-dir=" + profile, "--autoplay-policy=no-user-gesture-required", pageURL}
	case "firefox":
		args = []string{"--headless", "--no-remote", "--profile", profile, pageURL}
	default:
		os.RemoveAll(profile)
		return nil, fmt.Errorf("unknown browser %q", b.Name)
	}
	p, err := startTree(b.Path, args, log)
	if err != nil {
		os.RemoveAll(profile)
		return nil, err
	}
	p.profile = profile
	return p, nil
}

// treeProcess is a started process and every process it starts: in a
// process group of its own on Unix, in a job object on Windows.
type treeProcess struct {
	cmd     *exec.Cmd
	tree    *processTree
	exited  chan struct{}
	profile string // removed after the processes ended; empty for none
}

func startTree(path string, args []string, log io.Writer) (*treeProcess, error) {
	cmd := exec.Command(path, args...)
	cmd.Stdout, cmd.Stderr = log, log
	// A helper that keeps a copy of the output open must not hold up Wait.
	cmd.WaitDelay = time.Second
	prepareTree(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &treeProcess{cmd: cmd, tree: attachTree(cmd), exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.exited)
	}()
	return p, nil
}

func (p *treeProcess) Stop() error {
	err := p.tree.kill()
	select {
	case <-p.exited:
	case <-time.After(browserStopWait):
		err = errors.Join(err, fmt.Errorf("%s did not end within %v of the kill", p.cmd.Path, browserStopWait))
	}
	p.tree.wait(browserStopWait)
	p.tree.release()
	if p.profile != "" {
		err = errors.Join(err, removeProfile(p.profile))
	}
	return err
}

// removeProfile removes a profile directory, trying again for a while: a
// process that just died may still hold a file of it on Windows.
func removeProfile(dir string) error {
	var err error
	for range 20 {
		if err = os.RemoveAll(dir); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

// safariBrowser is Safari under a WebDriver session of safaridriver.
type safariBrowser struct {
	driver  *treeProcess
	base    string
	session string
}

// startSafari starts safaridriver on a free port, opens a WebDriver session
// of Safari and navigates it to the page.
func startSafari(driver, pageURL string, log io.Writer) (browserProcess, error) {
	port, err := freeTCPPort()
	if err != nil {
		return nil, err
	}
	d, err := startTree(driver, []string{"-p", strconv.Itoa(port)}, log)
	if err != nil {
		return nil, err
	}
	s := &safariBrowser{driver: d, base: "http://localhost:" + strconv.Itoa(port)}
	fail := func(err error) (browserProcess, error) {
		return nil, errors.Join(err, s.Stop())
	}
	if err := s.waitReady(); err != nil {
		return fail(err)
	}
	var created struct {
		Value struct {
			SessionID string `json:"sessionId"`
		} `json:"value"`
	}
	caps := map[string]any{"capabilities": map[string]any{"alwaysMatch": map[string]any{"browserName": "safari"}}}
	if err := s.call(http.MethodPost, "/session", caps, &created, safariStartWait); err != nil {
		return fail(fmt.Errorf("new session: %w", err))
	}
	if created.Value.SessionID == "" {
		return fail(errors.New("new session: no session ID"))
	}
	s.session = created.Value.SessionID
	if err := s.call(http.MethodPost, "/session/"+s.session+"/url", map[string]string{"url": pageURL}, nil, safariStartWait); err != nil {
		return fail(fmt.Errorf("navigate: %w", err))
	}
	return s, nil
}

// waitReady waits until safaridriver answers its status.
func (s *safariBrowser) waitReady() error {
	deadline := time.Now().Add(safariStartWait)
	for {
		err := s.call(http.MethodGet, "/status", nil, nil, 5*time.Second)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("safaridriver did not answer within %v: %w", safariStartWait, err)
		}
		select {
		case <-s.driver.exited:
			return fmt.Errorf("safaridriver exited: %s", s.driver.cmd.ProcessState)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// call makes one WebDriver call and decodes its answer into out.
func (s *safariBrowser) call(method, path string, in, out any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(data))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Stop ends the WebDriver session, which closes Safari's window, and kills
// safaridriver.
func (s *safariBrowser) Stop() error {
	var err error
	if s.session != "" {
		err = s.call(http.MethodDelete, "/session/"+s.session, nil, nil, 10*time.Second)
	}
	return errors.Join(err, s.driver.Stop())
}

// freeTCPPort returns a port on the loopback address nothing listens on.
func freeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
