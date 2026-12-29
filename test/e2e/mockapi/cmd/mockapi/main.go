// Command mockapi runs a mock Central API server for end-to-end testing.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/test/e2e/mockapi"
)

func main() {
	addr := flag.String("addr", ":0", "listen address (host:port)")
	tlsAddr := flag.String("tls-addr", ":8443", "TLS listen address for local endpoints (host:port)")
	apiTLSAddr := flag.String("api-tls-addr", "", "TLS listen address for the control plane API (host:port); empty runs no such listener")
	check := flag.String("check", "", "healthcheck URL (GET and exit 0/1)")
	dnsAddr := flag.String("dns-addr", "", "DNS stub listen address for UDP and TCP (host:port); empty runs no stub")
	ntpAddr := flag.String("ntp-addr", "", "NTP stub listen address for UDP (host:port); empty runs no stub")
	var proxies proxyFlags
	flag.StringVar(&proxies.addr, "proxy-addr", "", "listen address of a CONNECT proxy in front of -api-tls-addr (host:port); empty runs no such proxy")
	flag.StringVar(&proxies.tlsAddr, "proxy-tls-addr", "", "TLS listen address of a CONNECT proxy in front of -api-tls-addr (host:port); empty runs no such proxy")
	flag.StringVar(&proxies.target, "proxy-target", "", "only host:port the proxies accept in a CONNECT; empty accepts any")
	flag.StringVar(&proxies.credentials, "proxy-credentials", "", "credentials the proxies ask for (user:password); empty asks for none")
	flag.Parse()

	// Healthcheck mode: GET the URL and exit with 0 (ok) or 1 (fail).
	if *check != "" {
		resp, err := http.Get(*check)
		if err != nil || resp.StatusCode >= 400 {
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	srv := mockapi.New()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		logger.Error("listen failed", "addr", *addr, "error", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stdout, "MOCKAPI_ADDR=%s\n", ln.Addr().String())
	logger.Info("mock API server started", "addr", ln.Addr().String())

	httpSrv := &http.Server{Handler: srv.Handler()}

	// Start TLS listener for local endpoints.
	tlsLn, err := net.Listen("tcp", *tlsAddr)
	if err != nil {
		logger.Error("TLS listen failed", "addr", *tlsAddr, "error", err)
		os.Exit(1)
	}
	tlsCfg, caPEM := mockapi.GenerateCATLSConfig()
	srv.SetTLSCA(caPEM)
	tlsSrv := &http.Server{
		Handler:   srv.TLSHandler(),
		TLSConfig: tlsCfg,
	}
	tlsLnTLS := tls.NewListener(tlsLn, tlsCfg)
	logger.Info("TLS server started", "addr", tlsLn.Addr().String())

	// The control plane API over TLS, for a suite that proves a client trusts
	// the mock's CA from a file. It serves the same handler, bearer gate
	// included, as the plain listener, and presents the same leaf as the
	// local endpoint listener, so only the transport differs.
	var apiTLSSrv *http.Server
	var apiTLSLnTLS net.Listener
	var apiTLSBound net.Addr
	if *apiTLSAddr != "" {
		apiTLSLn, err := net.Listen("tcp", *apiTLSAddr)
		if err != nil {
			logger.Error("API TLS listen failed", "addr", *apiTLSAddr, "error", err)
			os.Exit(1)
		}
		apiTLSSrv = &http.Server{
			Handler:   srv.Handler(),
			TLSConfig: tlsCfg,
		}
		apiTLSLnTLS = tls.NewListener(apiTLSLn, tlsCfg)
		apiTLSBound = apiTLSLn.Addr()
		logger.Info("API TLS server started", "addr", apiTLSBound.String())
	}

	dnsStub, err := startDNSStub(*dnsAddr, logger)
	if err != nil {
		logger.Error("DNS stub listen failed", "addr", *dnsAddr, "error", err)
		os.Exit(1)
	}
	// PUT and DELETE /test/dnssd/{domain} publish DNS-SD domains on the
	// stub. Without -dns-addr they answer 503.
	srv.SetDNSStub(dnsStub)

	ntpStub, err := startNTPStub(*ntpAddr, logger)
	if err != nil {
		logger.Error("NTP stub listen failed", "addr", *ntpAddr, "error", err)
		os.Exit(1)
	}
	// POST /test/configure-ntp sets the stub's answer and GET /test/ntp reads
	// its query count. Without -ntp-addr both answer 503.
	srv.SetNTPStub(ntpStub)

	plainProxy, tlsProxy, err := startProxies(proxies, apiTLSBound, tlsCfg, logger)
	if err != nil {
		logger.Error("proxy start failed", "error", err)
		os.Exit(1)
	}
	srv.SetProxies(plainProxy, tlsProxy)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The uplink stand-ins a suite starts with PUT /test/uplink-standins/
	// lead their tunnels to the API TLS listener, as the proxies do, admit
	// the proxies' target alone, and stop with ctx. Without -api-tls-addr
	// or -proxy-target a PUT answers 503.
	srv.SetUplinkStandins(ctx, loopbackAddr(apiTLSBound), proxies.target)

	go func() {
		<-ctx.Done()
		logger.Info("shutting down")
		httpSrv.Close()
		tlsSrv.Close()
		if apiTLSSrv != nil {
			apiTLSSrv.Close()
		}
	}()

	if dnsStub != nil {
		go func() {
			if err := dnsStub.Serve(ctx); err != nil {
				logger.Error("DNS stub serve failed", "error", err)
			}
		}()
	}

	if ntpStub != nil {
		go func() {
			if err := ntpStub.Serve(ctx); err != nil {
				logger.Error("NTP stub serve failed", "error", err)
			}
		}()
	}

	for _, proxy := range []*proxytest.Proxy{plainProxy, tlsProxy} {
		if proxy == nil {
			continue
		}
		go func() {
			if err := proxy.Serve(ctx); err != nil {
				logger.Error("proxy serve failed", "addr", proxy.Addr().String(), "error", err)
			}
		}()
	}

	go func() {
		if err := tlsSrv.Serve(tlsLnTLS); err != nil && err != http.ErrServerClosed {
			logger.Error("TLS serve failed", "error", err)
		}
	}()

	if apiTLSSrv != nil {
		go func() {
			if err := apiTLSSrv.Serve(apiTLSLnTLS); err != nil && err != http.ErrServerClosed {
				logger.Error("API TLS serve failed", "error", err)
			}
		}()
	}

	if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
		logger.Error("serve failed", "error", err)
		os.Exit(1)
	}
}

// startDNSStub binds the DNS stub on addr, UDP and TCP, and logs the address
// it got, so a suite that passes port 0 learns the port. An empty addr runs
// no stub: it binds nothing and returns nil and no error. A failed bind
// returns the error and logs nothing.
func startDNSStub(addr string, logger *slog.Logger) (*mockapi.DNSStub, error) {
	if addr == "" {
		return nil, nil
	}
	stub, err := mockapi.ListenDNS(addr)
	if err != nil {
		return nil, err
	}
	logger.Info("DNS stub started", "addr", stub.Addr().String())
	return stub, nil
}

// startNTPStub binds the NTP stub on addr and logs the address it got, as
// startDNSStub does for the DNS stub. An empty addr runs no stub: it binds
// nothing and returns nil and no error. A failed bind returns the error and
// logs nothing.
func startNTPStub(addr string, logger *slog.Logger) (*mockapi.NTPStub, error) {
	if addr == "" {
		return nil, nil
	}
	stub, err := mockapi.ListenNTP(addr)
	if err != nil {
		return nil, err
	}
	logger.Info("NTP stub started", "addr", stub.Addr().String())
	return stub, nil
}

// proxyFlags holds the values of the -proxy-* flags.
type proxyFlags struct {
	addr        string
	tlsAddr     string
	target      string
	credentials string
}

// startProxies binds the CONNECT proxies the flags name, a plain one on addr
// and a TLS one on tlsAddr that presents the leaf of tlsCfg, and logs the
// address each got. A proxy whose address is empty is nil. Both lead every
// tunnel they admit to the API TLS listener, which is bound to apiTLS, over
// loopback, so a suite can name a target only the proxy accepts, one its own
// network does not resolve. A nil apiTLS, with a proxy to start, and
// credentials without a colon are errors, and so is a failed bind.
func startProxies(flags proxyFlags, apiTLS net.Addr, tlsCfg *tls.Config, logger *slog.Logger) (plain, tlsProxy *proxytest.Proxy, err error) {
	username, password, ok := strings.Cut(flags.credentials, ":")
	if flags.credentials != "" && !ok {
		return nil, nil, errors.New("-proxy-credentials must be user:password")
	}
	if flags.addr == "" && flags.tlsAddr == "" {
		return nil, nil, nil
	}
	upstream := loopbackAddr(apiTLS)
	if upstream == "" {
		return nil, nil, errors.New("-proxy-addr and -proxy-tls-addr need -api-tls-addr")
	}
	opts := proxytest.Options{
		Username: username,
		Password: password,
		Target:   flags.target,
		Upstream: upstream,
	}
	if flags.addr != "" {
		if plain, err = proxytest.Listen(flags.addr, opts); err != nil {
			return nil, nil, err
		}
		logger.Info("proxy started", "addr", plain.Addr().String())
	}
	if flags.tlsAddr != "" {
		opts.TLS = tlsCfg
		if tlsProxy, err = proxytest.Listen(flags.tlsAddr, opts); err != nil {
			return nil, nil, err
		}
		logger.Info("TLS proxy started", "addr", tlsProxy.Addr().String())
	}
	return plain, tlsProxy, nil
}

// loopbackAddr is the loopback address of the port addr is bound to, the
// address the proxies and stand-ins lead their tunnels to. A nil addr, no
// API TLS listener, is "".
func loopbackAddr(addr net.Addr) string {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return ""
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(tcp.Port))
}
