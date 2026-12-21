package main

import (
	"bytes"
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/pion/turn/v5"
	"github.com/plexsphere/plexd/internal/tlstest"
)

// The one user of the test server, with a username of the relay's form. The
// credentials are odd enough that a test finds them in any output that leaks
// one.
const (
	testUser        = "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
	testCredential  = "Zq7-credential-of-the-probe-test"
	wrongCredential = "Yx3-wrong-credential-of-the-probe-test"
	testRealm       = "plexsphere"
)

// refusedPeer is the address the test server's permission handler refuses. A
// permission sends nothing to its address, so the address needs no socket.
var refusedPeer = netip.MustParseAddrPort("192.0.2.7:7311")

// turnServer is a pion TURN server on 127.0.0.1 that stands in for a bridge's
// desktop relay, over UDP and over TLS: one user under one realm, relayed
// addresses on 127.0.0.1, and a permission for every address but refusedPeer.
type turnServer struct {
	udp string // host:port of its UDP socket
	tls string // host:port of its TLS listener
	ca  string // PEM file of the CA its TLS leaf chains to, a leaf for localhost
}

func startTURNServer(t *testing.T) *turnServer {
	t.Helper()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udp.Close()
		t.Fatal(err)
	}
	ca := tlstest.NewCA(t)
	relays := func() turn.RelayAddressGenerator {
		return &turn.RelayAddressGeneratorStatic{RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1"}
	}
	permit := func(_ net.Addr, peer net.IP) bool {
		addr, ok := netip.AddrFromSlice(peer)
		return ok && addr.Unmap() != refusedPeer.Addr()
	}
	srv, err := turn.NewServer(turn.ServerConfig{
		Realm: testRealm,
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			if ra.Username != testUser || ra.Realm != testRealm {
				return "", nil, false
			}
			return ra.Username, turn.GenerateAuthKey(ra.Username, ra.Realm, testCredential), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            udp,
			RelayAddressGenerator: relays(),
			PermissionHandler:     permit,
		}},
		ListenerConfigs: []turn.ListenerConfig{{
			Listener:              tls.NewListener(tcp, ca.ServerTLSConfig(t)),
			RelayAddressGenerator: relays(),
			PermissionHandler:     permit,
		}},
		LoggerFactory: quietLogs,
	})
	if err != nil {
		_ = udp.Close()
		_ = tcp.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return &turnServer{udp: udp.LocalAddr().String(), tls: tcp.Addr().String(), ca: ca.File()}
}

// udpArgs are the flags of a probe over UDP with the right credential.
func (s *turnServer) udpArgs(peer netip.AddrPort, expect string) []string {
	return []string{
		"-server", s.udp,
		"-username", testUser, "-credential", testCredential,
		"-peer", peer.String(), "-expect", expect,
	}
}

// tlsArgs are the flags of a probe over TLS with the right credential, under
// the name the server's leaf holds and with its CA as the only root.
func (s *turnServer) tlsArgs(peer netip.AddrPort, expect string) []string {
	return []string{
		"-server", s.tls, "-transport", "tls", "-server-name", "localhost", "-ca", s.ca,
		"-username", testUser, "-credential", testCredential,
		"-peer", peer.String(), "-expect", expect,
	}
}

// with returns args with the value of name replaced, or added when args do
// not hold name.
func with(args []string, name, value string) []string {
	out := slices.Clone(args)
	if i := slices.Index(out, name); i >= 0 {
		out[i+1] = value
		return out
	}
	return append(out, name, value)
}

// startEcho starts a UDP socket on 127.0.0.1 that answers every datagram with
// answer(datagram), sent back to where it came from. A nil answer reads and
// never answers.
func startEcho(t *testing.T, answer func([]byte) []byte) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if answer != nil {
				_, _ = conn.WriteTo(answer(buf[:n]), from)
			}
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// same answers a datagram with its own bytes.
func same(b []byte) []byte { return b }

// probeRun is what one run of the probe returned and wrote.
type probeRun struct {
	code           int
	stdout, stderr string
}

// runProbe runs the probe with args. It fails the test when an output holds a
// credential.
func runProbe(t *testing.T, args ...string) probeRun {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	r := probeRun{code: code, stdout: stdout.String(), stderr: stderr.String()}
	for _, secret := range []string{testCredential, wrongCredential} {
		if strings.Contains(r.stdout, secret) || strings.Contains(r.stderr, secret) {
			t.Errorf("an output holds a credential:\nstdout: %s\nstderr: %s", r.stdout, r.stderr)
		}
	}
	return r
}

// passes checks that the probe exited 0 with one line on stdout that matches
// pattern, and wrote nothing to stderr.
func (r probeRun) passes(t *testing.T, pattern string) {
	t.Helper()
	if r.code != 0 || r.stderr != "" || !regexp.MustCompile(`^turnprobe: `+pattern+`\n$`).MatchString(r.stdout) {
		t.Fatalf("got exit %d\nstdout: %q\nstderr: %q\nwant exit 0 and stdout matching %q", r.code, r.stdout, r.stderr, pattern)
	}
}

// fails checks that the probe exited 1 with nothing on stdout and a line on
// stderr that holds want.
func (r probeRun) fails(t *testing.T, want string) {
	t.Helper()
	if r.code != 1 || r.stdout != "" || !strings.HasPrefix(r.stderr, "turnprobe: want ") || !strings.Contains(r.stderr, want) {
		t.Fatalf("got exit %d\nstdout: %q\nstderr: %q\nwant exit 1 and stderr holding %q", r.code, r.stdout, r.stderr, want)
	}
}

// closedPort returns the address of a port on 127.0.0.1 that a socket of
// network held a moment ago and nothing holds now.
func closedPort(t *testing.T, network string) string {
	t.Helper()
	var addr string
	switch network {
	case "udp":
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = conn.LocalAddr().String()
		_ = conn.Close()
	case "tcp":
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = ln.Addr().String()
		_ = ln.Close()
	}
	return addr
}

func TestProbe_EchoOverUDP(t *testing.T) {
	srv := startTURNServer(t)
	peer := startEcho(t, same)

	runProbe(t, srv.udpArgs(peer, "echo")...).
		passes(t, `echo ok over udp: relayed address 127\.0\.0\.1:\d+, peer `+regexp.QuoteMeta(peer.String()))
}

func TestProbe_EchoOverTLS(t *testing.T) {
	srv := startTURNServer(t)
	peer := startEcho(t, same)

	t.Run("verified", func(t *testing.T) {
		runProbe(t, srv.tlsArgs(peer, "echo")...).
			passes(t, `echo ok over tls: relayed address 127\.0\.0\.1:\d+, peer `+regexp.QuoteMeta(peer.String()))
	})
	t.Run("other server name", func(t *testing.T) {
		r := runProbe(t, with(srv.tlsArgs(peer, "echo"), "-server-name", "other.test")...)
		r.fails(t, "want echo, got no connection to "+srv.tls)
		r.fails(t, "other.test")
	})
	t.Run("other CA", func(t *testing.T) {
		r := runProbe(t, with(srv.tlsArgs(peer, "echo"), "-ca", tlstest.NewCA(t).File())...)
		r.fails(t, "want echo, got no connection to "+srv.tls)
		r.fails(t, "certificate")
	})
	t.Run("server name from the address", func(t *testing.T) {
		// The leaf holds 127.0.0.1 as well, the host of -server.
		args := slices.Delete(srv.tlsArgs(peer, "echo"), 4, 6)
		if slices.Contains(args, "-server-name") {
			t.Fatalf("args still hold -server-name: %q", args)
		}
		runProbe(t, args...).
			passes(t, `echo ok over tls: relayed address 127\.0\.0\.1:\d+, peer `+regexp.QuoteMeta(peer.String()))
	})
}

func TestProbe_AllocateRefused(t *testing.T) {
	srv := startTURNServer(t)
	peer := startEcho(t, same)

	t.Run("wrong credential over udp", func(t *testing.T) {
		runProbe(t, with(srv.udpArgs(peer, "allocate-refused"), "-credential", wrongCredential)...).
			passes(t, `allocate refused: error 401( .+)?`)
	})
	t.Run("wrong credential over tls", func(t *testing.T) {
		runProbe(t, with(srv.tlsArgs(peer, "allocate-refused"), "-credential", wrongCredential)...).
			passes(t, `allocate refused: error 401( .+)?`)
	})
	t.Run("unknown username", func(t *testing.T) {
		runProbe(t, with(srv.udpArgs(peer, "allocate-refused"), "-username", "someone-else")...).
			passes(t, `allocate refused: error 401( .+)?`)
	})
	t.Run("allocated", func(t *testing.T) {
		runProbe(t, srv.udpArgs(peer, "allocate-refused")...).
			fails(t, "want allocate-refused, got allocated relayed address 127.0.0.1:")
	})
	t.Run("echo expected", func(t *testing.T) {
		runProbe(t, with(srv.udpArgs(peer, "echo"), "-credential", wrongCredential)...).
			fails(t, "want echo, got allocate refused: error 401")
	})
}

// needsKernelRefusal skips t on Windows, which reports neither an ICMP port
// unreachable on UDP nor a refused connect as ECONNREFUSED.
func needsKernelRefusal(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports neither an ICMP port unreachable on UDP nor a refused connect as ECONNREFUSED")
	}
}

func TestProbe_Unreachable(t *testing.T) {
	srv := startTURNServer(t)
	peer := startEcho(t, same)

	t.Run("udp", func(t *testing.T) {
		needsKernelRefusal(t)
		port := closedPort(t, "udp")
		runProbe(t, with(srv.udpArgs(peer, "unreachable"), "-server", port)...).
			passes(t, `nothing listens on `+regexp.QuoteMeta(port)+`: .*refused`)
	})
	t.Run("tls", func(t *testing.T) {
		needsKernelRefusal(t)
		port := closedPort(t, "tcp")
		runProbe(t, with(srv.tlsArgs(peer, "unreachable"), "-server", port)...).
			passes(t, `nothing listens on `+regexp.QuoteMeta(port)+`: .*refused`)
	})
	// A relay that answers, even with a refusal, is one that listens: an
	// opted-out bridge must not pass because the credential is wrong or
	// has expired.
	t.Run("error response over udp", func(t *testing.T) {
		runProbe(t, with(srv.udpArgs(peer, "unreachable"), "-credential", wrongCredential)...).
			fails(t, "want unreachable, got allocate refused: error 401")
	})
	t.Run("error response over tls", func(t *testing.T) {
		runProbe(t, with(srv.tlsArgs(peer, "unreachable"), "-credential", wrongCredential)...).
			fails(t, "want unreachable, got allocate refused: error 401")
	})
	t.Run("allocated", func(t *testing.T) {
		runProbe(t, srv.udpArgs(peer, "unreachable")...).
			fails(t, "want unreachable, got allocated relayed address 127.0.0.1:")
	})
	t.Run("allocate-refused expected", func(t *testing.T) {
		needsKernelRefusal(t)
		port := closedPort(t, "udp")
		runProbe(t, with(srv.udpArgs(peer, "allocate-refused"), "-server", port)...).
			fails(t, "want allocate-refused, got nothing listens on "+port)
	})
	t.Run("echo expected", func(t *testing.T) {
		needsKernelRefusal(t)
		port := closedPort(t, "udp")
		runProbe(t, with(srv.udpArgs(peer, "echo"), "-server", port)...).
			fails(t, "want echo, got nothing listens on "+port)
	})
}

func TestProbe_SilenceIsNoRefusal(t *testing.T) {
	silent := startEcho(t, nil)
	peer := startEcho(t, same)

	for _, expect := range []string{"allocate-refused", "unreachable"} {
		t.Run(expect, func(t *testing.T) {
			runProbe(t, "-server", silent.String(), "-username", testUser, "-credential", testCredential,
				"-peer", peer.String(), "-expect", expect, "-timeout", "300ms").
				fails(t, "want "+expect+", got allocate failed: no answer within 300ms")
		})
	}
}

func TestProbe_PermissionRefused(t *testing.T) {
	srv := startTURNServer(t)
	peer := startEcho(t, same)

	t.Run("udp", func(t *testing.T) {
		runProbe(t, srv.udpArgs(refusedPeer, "permission-refused")...).
			passes(t, `permission for 192\.0\.2\.7 refused on relayed address 127\.0\.0\.1:\d+: error 403( .+)?`)
	})
	t.Run("tls", func(t *testing.T) {
		runProbe(t, srv.tlsArgs(refusedPeer, "permission-refused")...).
			passes(t, `permission for 192\.0\.2\.7 refused on relayed address 127\.0\.0\.1:\d+: error 403( .+)?`)
	})
	t.Run("granted", func(t *testing.T) {
		runProbe(t, srv.udpArgs(peer, "permission-refused")...).
			fails(t, "want permission-refused, got permission for 127.0.0.1 granted on relayed address 127.0.0.1:")
	})
	t.Run("echo expected", func(t *testing.T) {
		runProbe(t, srv.udpArgs(refusedPeer, "echo")...).
			fails(t, "want echo, got permission for 192.0.2.7 refused")
	})
}

func TestProbe_EchoNeedsTheSameBytes(t *testing.T) {
	srv := startTURNServer(t)

	t.Run("other bytes", func(t *testing.T) {
		// "turnprobe " starts the payload, so the upper case differs.
		peer := startEcho(t, func(b []byte) []byte { return bytes.ToUpper(b) })
		r := runProbe(t, srv.udpArgs(peer, "echo")...)
		r.fails(t, "want echo, got no echo from "+peer.String()+" through relayed address 127.0.0.1:")
		r.fails(t, "bytes that differ from the")
	})
	t.Run("no answer", func(t *testing.T) {
		peer := startEcho(t, nil)
		r := runProbe(t, with(srv.udpArgs(peer, "echo"), "-timeout", "1500ms")...)
		r.fails(t, "want echo, got no echo from "+peer.String()+" through relayed address 127.0.0.1:")
		r.fails(t, "no answer within 1.5s")
	})
}

func TestProbe_UsageErrors(t *testing.T) {
	valid := []string{
		"-server", "127.0.0.1:3478", "-username", testUser, "-credential", testCredential,
		"-peer", "10.99.0.2:7311", "-expect", "echo",
	}
	dir := t.TempDir()
	missingFile := filepath.Join(dir, "missing.pem")
	notPEM := filepath.Join(dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("no certificate here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no flags", nil, "-server is required"},
		{"server without port", with(valid, "-server", "127.0.0.1"), "-server"},
		{"server without host", with(valid, "-server", ":3478"), "has no host"},
		{"server port zero", with(valid, "-server", "127.0.0.1:0"), "no number from 1 to 65535"},
		{"server port too large", with(valid, "-server", "127.0.0.1:65536"), "no number from 1 to 65535"},
		{"other transport", with(valid, "-transport", "tcp"), "neither udp nor tls"},
		{"server name over udp", with(valid, "-server-name", "relay.test"), "need -transport tls"},
		{"ca over udp", with(valid, "-ca", "/dev/null"), "need -transport tls"},
		{"missing ca file", with(with(valid, "-transport", "tls"), "-ca", missingFile), "-ca:"},
		{"ca file without certificate", with(with(valid, "-transport", "tls"), "-ca", notPEM), "holds no PEM certificate"},
		{"no username", with(valid, "-username", ""), "-username is required"},
		{"no credential", with(valid, "-credential", ""), "-credential is required"},
		{"no peer", with(valid, "-peer", ""), "-peer is required"},
		{"peer name", with(valid, "-peer", "meshnode:7311"), "-peer:"},
		{"peer without port", with(valid, "-peer", "10.99.0.2"), "-peer:"},
		{"peer port zero", with(valid, "-peer", "10.99.0.2:0"), "has port 0"},
		{"no expect", with(valid, "-expect", ""), "-expect is required"},
		{"other expect", with(valid, "-expect", "relay"), "is none of echo, allocate-refused, permission-refused and unreachable"},
		{"zero timeout", with(valid, "-timeout", "0s"), "is not positive"},
		{"bad timeout", with(valid, "-timeout", "soon"), "invalid value"},
		{"unknown flag", with(valid, "-realm", "plexsphere"), "flag provided but not defined: -realm"},
		{"argument", append(slices.Clone(valid), "extra"), `unexpected argument "extra"`},
		{"help", []string{"-h"}, "usage: turnprobe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runProbe(t, tc.args...)
			if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, tc.want) || !strings.Contains(r.stderr, "usage: turnprobe") {
				t.Fatalf("got exit %d\nstdout: %q\nstderr: %q\nwant exit 2 and the usage with %q", r.code, r.stdout, r.stderr, tc.want)
			}
		})
	}
}
