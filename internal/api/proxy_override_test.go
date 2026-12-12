package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
)

const directInfo = "control plane reached directly"

// stubEmptySystemPool makes the system roots an empty pool until the test
// ends, so a CA the test made is trusted only where the test puts it, and
// Go's own verifier runs on every platform (see trustOnly).
func stubEmptySystemPool(t *testing.T) {
	t.Helper()
	stubSystemCertPool(t, func() (*x509.CertPool, error) { return x509.NewCertPool(), nil })
}

// CheckProxy refuses each URL, password and bundle the contract forbids
// with a short message that holds neither the URL nor a password, and
// accepts an https proxy with a user, a CA bundle and a password.
func TestCheckProxy(t *testing.T) {
	caPEM := readCAFile(t, tlstest.NewCA(t))
	https := newProxyClient(t, Config{BaseURL: "https://cp.example"}, discardLogger())
	plain := newProxyClient(t, Config{BaseURL: "http://cp.example"}, discardLogger())
	skip := newProxyClient(t, Config{BaseURL: "https://cp.example", TLSInsecureSkipVerify: true}, discardLogger())

	const password = "proxy-password-under-test"
	// urlOf returns an http proxy URL of n bytes.
	urlOf := func(n int) string { return "http://" + strings.Repeat("p", n-len("http://:1")) + ":1" }
	// bundleOf returns the CA's PEM padded with text that is not PEM to n
	// bytes.
	bundleOf := func(n int) []byte { return append(slices.Clone(caPEM), strings.Repeat("#", n-len(caPEM))...) }

	tests := []struct {
		name   string
		client *ControlPlane
		p      ProxyOverride
		want   string
	}{
		{name: "a 513-byte url", p: ProxyOverride{URL: urlOf(513)}, want: "proxy url is longer than 512 bytes"},
		{name: "a 512-byte url", p: ProxyOverride{URL: urlOf(512)}},
		{name: "not a URL", p: ProxyOverride{URL: "http://proxy.example:port"}, want: "proxy url is not a valid URL"},
		{name: "a socks5 url", p: ProxyOverride{URL: "socks5://p:1"}, want: `proxy url: scheme "socks5" is not supported, want http or https`},
		{name: "no url", p: ProxyOverride{}, want: `proxy url: scheme "" is not supported, want http or https`},
		{name: "no host", p: ProxyOverride{URL: "http://:1"}, want: "proxy url has no host"},
		{name: "a path", p: ProxyOverride{URL: "http://p:1/path"}, want: "proxy url must not carry a path, query or fragment"},
		{name: "a query", p: ProxyOverride{URL: "http://p:1?q=1"}, want: "proxy url must not carry a path, query or fragment"},
		{name: "a fragment", p: ProxyOverride{URL: "http://p:1#f"}, want: "proxy url must not carry a path, query or fragment"},
		{name: "a password in the url", p: ProxyOverride{URL: "http://u:" + password + "@p:1"}, want: "proxy url carries a password"},
		{name: "an empty password in the url", p: ProxyOverride{URL: "http://u:@p:1"}, want: "proxy url carries a password"},
		{
			name: "a password without a user", p: ProxyOverride{URL: "http://p:1", Password: password},
			want: "proxy password needs a user name in the proxy url",
		},
		{
			name: "a 6145-byte bundle", p: ProxyOverride{URL: "https://p:1", CABundle: bundleOf(6145)},
			want: "proxy ca bundle is larger than 6144 bytes",
		},
		{name: "a 6144-byte bundle", p: ProxyOverride{URL: "https://p:1", CABundle: bundleOf(6144)}},
		{
			name: "a bundle without a certificate", p: ProxyOverride{URL: "https://p:1", CABundle: []byte("not a certificate\n")},
			want: "proxy ca bundle holds no certificate",
		},
		{
			name: "a bundle beside an http url", p: ProxyOverride{URL: "http://p:1", CABundle: caPEM},
			want: "proxy ca bundle needs an https proxy url",
		},
		{name: "a client with an http base url", client: plain, p: ProxyOverride{URL: "http://p:1"}, want: "proxy url needs an https base_url"},
		{
			name: "a client that skips verification", client: skip,
			p:    ProxyOverride{URL: "https://ops@proxy.example:3128", CABundle: caPEM, Password: password},
			want: "tls_insecure_skip_verify is set",
		},
		{name: "an https proxy with a user, a bundle and a password", p: ProxyOverride{URL: "https://ops@proxy.example:3128", CABundle: caPEM, Password: password}},
		{name: "an http proxy with a user and a password", p: ProxyOverride{URL: "http://ops@proxy.example:3128", Password: password}},
		{name: "an https proxy without a bundle", p: ProxyOverride{URL: "https://proxy.example"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := tt.client
			if c == nil {
				c = https
			}
			err := c.CheckProxy(tt.p)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("CheckProxy = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tt.want {
				t.Fatalf("CheckProxy = %v, want %q", err, tt.want)
			}
			if tt.p.URL != "" && strings.Contains(err.Error(), tt.p.URL) {
				t.Errorf("message %q holds the URL", err)
			}
			if strings.Contains(err.Error(), password) {
				t.Errorf("message %q holds the password", err)
			}
			if len(err.Error()) > 256 {
				t.Errorf("message is %d bytes, want at most 256", len(err.Error()))
			}
		})
	}
}

// SetProxy returns CheckProxy's refusal and leaves route 0 as it was.
func TestSetProxy_RefusedChangesNothing(t *testing.T) {
	logs := &logCapture{}
	c := newProxyClient(t, Config{BaseURL: "https://cp.example"}, slog.New(logs))
	err := c.SetProxy(&ProxyOverride{URL: "socks5://p:1"})
	if want := c.CheckProxy(ProxyOverride{URL: "socks5://p:1"}); err == nil || err.Error() != want.Error() {
		t.Fatalf("SetProxy = %v, want CheckProxy's %v", err, want)
	}
	if c.zero.Load() != c.configured {
		t.Error("route 0 changed, want the configured one")
	}
	if got, want := c.Path(), (ControlPlanePath{Kind: ControlPlanePathDirect}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
	if n := logs.count(); n != 0 {
		t.Errorf("logged %d lines, want none", n)
	}
}

// On a client built without a proxy, SetProxy sends the next request as a
// CONNECT through the proxy with Basic credentials of the URL's user and the
// password, and Path reads proxy; SetProxy(nil) returns it to a direct
// connection.
func TestSetProxy_RoutesTheNextRequest(t *testing.T) {
	const password = "proxy-password-under-test"
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	p := startProxy(t, proxytest.Options{Username: "ops", Password: password})
	logs := &logCapture{}
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: ca.File()}, slog.New(logs))
	trustOnly(t, c, ca)

	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON before SetProxy: %v", err)
	}
	if got := p.Stats().Tunnels; got != 0 {
		t.Fatalf("tunnels before SetProxy = %d, want 0", got)
	}

	addr := p.Addr().String()
	if err := c.SetProxy(&ProxyOverride{URL: "http://ops@" + addr, Password: password}); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	if got, want := c.Path(), (ControlPlanePath{Kind: ControlPlanePathProxy}); got != want {
		t.Errorf("Path() after SetProxy = %+v, want %+v", got, want)
	}
	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON through the delivered proxy: %v", err)
	}
	stats := p.Stats()
	if stats.Tunnels != 1 || stats.RefusedAuth != 0 {
		t.Errorf("stats = %+v, want 1 tunnel and no refused credentials", stats)
	}
	if want := []string{cp.Listener.Addr().String()}; !slices.Equal(stats.Targets, want) {
		t.Errorf("targets = %q, want %q", stats.Targets, want)
	}
	if lines := logs.find(proxyInfo); len(lines) != 1 || lines[0].attrs["proxy"] != "http://ops:xxxxx@"+addr {
		t.Errorf("lines %q = %+v, want one with proxy=http://ops:xxxxx@%s", proxyInfo, lines, addr)
	}

	if err := c.SetProxy(nil); err != nil {
		t.Fatalf("SetProxy(nil): %v", err)
	}
	if got, want := c.Path(), (ControlPlanePath{Kind: ControlPlanePathDirect}); got != want {
		t.Errorf("Path() after SetProxy(nil) = %+v, want %+v", got, want)
	}
	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON after SetProxy(nil): %v", err)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("tunnels after SetProxy(nil) = %d, want still 1", got)
	}
	if n := len(logs.find(directInfo)); n != 1 {
		t.Errorf("logged %q %d times, want once", directInfo, n)
	}
	wantNoRecordContains(t, logs, password)
}

// An https proxy whose CA is in no system pool is trusted through the
// delivered bundle, for the client's requests and for DialTunnel. Without
// the bundle the same proxy is refused.
func TestSetProxy_TLSProxyWithItsCABundle(t *testing.T) {
	stubEmptySystemPool(t)
	cpCA, proxyCA := tlstest.NewCA(t), tlstest.NewCA(t)
	cp := cpCA.Server(t, okJSONHandler())
	p := startProxy(t, proxytest.Options{TLS: proxyCA.ServerTLSConfig(t)})
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: cpCA.File()}, discardLogger())
	trustOnly(t, c, cpCA)
	proxyURL := "https://" + p.Addr().String()

	if err := c.SetProxy(&ProxyOverride{URL: proxyURL, CABundle: readCAFile(t, proxyCA)}); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON through the https proxy: %v", err)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("tunnels after the request = %d, want 1", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := c.DialTunnel(ctx, cp.Listener.Addr().String())
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	conn.Close()
	if got := p.Stats().Tunnels; got != 2 {
		t.Errorf("tunnels after DialTunnel = %d, want 2", got)
	}

	if err := c.SetProxy(&ProxyOverride{URL: proxyURL}); err != nil {
		t.Fatalf("SetProxy without a bundle: %v", err)
	}
	err = getHealth(c)
	var verifyErr *tls.CertificateVerificationError
	if !errors.As(err, &verifyErr) || !hasProxyConnectError(err) {
		t.Errorf("error without the bundle = %v, want a certificate error reaching the proxy", err)
	}
}

// The delivered bundle verifies the proxy only: a control plane whose
// certificate only the bundle's CA signed is refused through that proxy.
func TestSetProxy_CABundleIsNotTrustedForTheControlPlane(t *testing.T) {
	stubEmptySystemPool(t)
	ca, other := tlstest.NewCA(t), tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	p := startProxy(t, proxytest.Options{TLS: ca.ServerTLSConfig(t)})
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: other.File()}, discardLogger())
	trustOnly(t, c, other)

	if err := c.SetProxy(&ProxyOverride{URL: "https://" + p.Addr().String(), CABundle: readCAFile(t, ca)}); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	err := getHealth(c)
	var verifyErr *tls.CertificateVerificationError
	if !errors.As(err, &verifyErr) {
		t.Errorf("error = %v, want a *tls.CertificateVerificationError", err)
	}
	if hasProxyConnectError(err) {
		t.Errorf("error = %v, want none with Op proxyconnect: the proxy was trusted", err)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("tunnels = %d, want 1", got)
	}
}

// SetProxy(nil) on a client built with proxy_url and proxy_password_file
// returns to that proxy with the file's password.
func TestSetProxy_NilRestoresTheConfiguredProxy(t *testing.T) {
	const filePassword = "file-password-under-test"
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	configured := startProxy(t, proxytest.Options{Username: "u", Password: filePassword})
	delivered := startProxy(t, proxytest.Options{})
	logs := &logCapture{}
	c := newProxyClient(t, Config{
		BaseURL:           cp.URL,
		TLSCAFile:         ca.File(),
		ProxyURL:          "http://u@" + configured.Addr().String(),
		ProxyPasswordFile: writeCAFixture(t, "proxy-password", []byte(filePassword+"\n")),
	}, slog.New(logs))
	trustOnly(t, c, ca)
	proxyPath := ControlPlanePath{Kind: ControlPlanePathProxy}

	if err := c.SetProxy(&ProxyOverride{URL: "http://" + delivered.Addr().String()}); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON through the delivered proxy: %v", err)
	}
	if got := c.Path(); got != proxyPath {
		t.Errorf("Path() with the delivered proxy = %+v, want %+v", got, proxyPath)
	}

	if err := c.SetProxy(nil); err != nil {
		t.Fatalf("SetProxy(nil): %v", err)
	}
	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON after SetProxy(nil): %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := c.DialTunnel(ctx, cp.Listener.Addr().String())
	if err != nil {
		t.Fatalf("DialTunnel after SetProxy(nil): %v", err)
	}
	conn.Close()
	if got := c.Path(); got != proxyPath {
		t.Errorf("Path() after SetProxy(nil) = %+v, want %+v", got, proxyPath)
	}
	if got := configured.Stats(); got.Tunnels != 2 || got.RefusedAuth != 0 {
		t.Errorf("configured proxy stats = %+v, want 2 tunnels and no refused credentials", got)
	}
	if got := delivered.Stats().Tunnels; got != 1 {
		t.Errorf("delivered proxy tunnels = %d, want 1", got)
	}
	lines := logs.find(proxyInfo)
	if want := "http://u:xxxxx@" + configured.Addr().String(); len(lines) != 3 || lines[2].attrs["proxy"] != want {
		t.Errorf("lines %q = %+v, want three, the last with proxy=%s", proxyInfo, lines, want)
	}
	wantNoRecordContains(t, logs, filePassword)
}

// An uplink route that is active stays active across SetProxy, and the
// woken probe returns the client to the new route 0 once it works.
func TestSetProxy_KeepsTheActiveUplinkRoute(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON through A: %v", err)
	}
	uplinkPath := ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}
	if got := r.c.Path(); got != uplinkPath {
		t.Fatalf("Path() = %+v, want %+v", got, uplinkPath)
	}

	p := startProxy(t, proxytest.Options{})
	if err := r.c.SetProxy(&ProxyOverride{URL: "http://" + p.Addr().String()}); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	if got := r.c.Path(); got != uplinkPath {
		t.Errorf("Path() right after SetProxy = %+v, want %+v", got, uplinkPath)
	}
	if got := r.c.rankedPaths(); len(got) != 2 || got[0].Kind != ControlPlanePathProxy {
		t.Errorf("ranked paths = %+v, want the proxy first, then A", got)
	}

	runProbe(t, r.c, time.Hour)
	waitFor(t, 5*time.Second, "the return to route 0", pathIs(r.c, ControlPlanePath{Kind: ControlPlanePathProxy}))
	if got := p.Stats().Tunnels; got < 1 {
		t.Errorf("proxy tunnels = %d, want the probe's", got)
	}
}
