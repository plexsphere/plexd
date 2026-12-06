package api

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// A control plane that accepts TCP and never speaks TLS holds the
// handshake of the direct route only until the request timeout. net/http
// detaches the dial from the request, so without that bound the handshake
// would outlive the request with its connection and its goroutine, which
// goleak (leak_test.go) would find.
func TestPaths_DirectHandshakeIsBounded(t *testing.T) {
	ended := make(chan error, 1)
	silent := fakeControlPlaneListener(t, func(conn net.Conn) {
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.Copy(io.Discard, conn)
		ended <- err
	})
	c := newProxyClient(t, Config{
		BaseURL:        "https://" + strings.TrimPrefix(silent, "http://"),
		RequestTimeout: 300 * time.Millisecond,
	}, discardLogger())

	start := time.Now()
	if err := getHealth(c); err == nil {
		t.Fatal("GetJSON against a listener that never speaks TLS = nil, want an error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("GetJSON returned after %v, want within 2s", elapsed)
	}
	select {
	case err := <-ended:
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("the connection was still open 5s later, want it closed after the request timeout")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the listener saw no connection")
	}
}
