package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
)

// ErrUplinkPinMismatch is the error of a dial to an uplink listener whose
// TLS key does not match the fingerprint pinned for it. The client sends
// nothing to such a listener: no CONNECT and no access key.
var ErrUplinkPinMismatch = errors.New("the listener's key does not match the pinned fingerprint")

// UplinkError is the failure of one dial to an uplink listener. Its text
// names the uplink Node, the address and, for a refused CONNECT, the
// target, never an access key's name or secret.
type UplinkError struct {
	// NodeID is the uplink Node's id, Address the host:port dialed, and
	// Target the host:port of the CONNECT.
	NodeID, Address, Target string
	// StatusCode is set when the listener refused the CONNECT, with the
	// status it answered.
	StatusCode int
	// Err is the cause of any other failure.
	Err error
}

// Error reads "api: uplink Node <id> at <address> refused CONNECT to
// <target>: <code> <status text>" for a refusal and "api: uplink Node <id>
// at <address>: <err>" otherwise. The status text comes from the code: the
// listener's own status line is not spliced into the message.
func (e *UplinkError) Error() string {
	if e.StatusCode != 0 {
		return fmt.Sprintf("api: uplink Node %s at %s refused CONNECT to %s: %d %s",
			e.NodeID, e.Address, e.Target, e.StatusCode, http.StatusText(e.StatusCode))
	}
	return fmt.Sprintf("api: uplink Node %s at %s: %v", e.NodeID, e.Address, e.Err)
}

// Unwrap returns Err.
func (e *UplinkError) Unwrap() error { return e.Err }

// dialUplink dials target, a host:port, through the uplink listener of u
// and runs the TLS handshake with target inside the tunnel. It tries the
// addresses of u in order, at its port, and returns the first connection
// with the address that carried it. When every address fails it returns
// errors.Join of each address's *UplinkError, in order.
func (c *ControlPlane) dialUplink(ctx context.Context, u *UplinkRoute, target string) (net.Conn, string, error) {
	errs := make([]error, 0, len(u.Addresses))
	for _, a := range u.Addresses {
		address := net.JoinHostPort(a, strconv.Itoa(u.Port))
		conn, err := c.dialUplinkAddress(ctx, u, address, target)
		if err == nil {
			return conn, address, nil
		}
		errs = append(errs, err)
	}
	return nil, "", errors.Join(errs...)
}

// dialUplinkAddress makes one attempt at address: a TCP connect bounded by
// connect_timeout, without the dial fallback of the control plane's name;
// TLS with the listener, whose key must match the pin of u; then, and only
// then, a CONNECT to target with the access key of u when it holds one, and
// the TLS handshake with target. request_timeout bounds every step after
// the connect.
func (c *ControlPlane) dialUplinkAddress(ctx context.Context, u *UplinkRoute, address, target string) (net.Conn, error) {
	fail := func(err error) error {
		return &UplinkError{NodeID: u.NodeID, Address: address, Target: target, Err: err}
	}
	dialer := &net.Dialer{Timeout: c.connectTimeout}
	raw, err := boundedDial(dialer.DialContext, c.requestTimeout)(ctx, "tcp", address)
	if err != nil {
		return nil, fail(err)
	}
	host, _, _ := net.SplitHostPort(address)
	pin := u.Fingerprint
	listener := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
		// The listener's certificate is self-signed: the pin is what
		// verifies it, in VerifyConnection, before the handshake ends.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrUplinkPinMismatch
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], pin[:]) != 1 {
				return ErrUplinkPinMismatch
			}
			return nil
		},
	})
	if err := listener.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fail(err)
	}

	authorization := ""
	if u.KeyName != "" {
		authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.KeyName+":"+u.KeySecret))
	}
	tunnel, err := connectThrough(ctx, listener, target, authorization)
	if err != nil {
		var refused *connectRefused
		if errors.As(err, &refused) {
			return nil, &UplinkError{NodeID: u.NodeID, Address: address, Target: target, StatusCode: refused.StatusCode}
		}
		return nil, fail(err)
	}
	conn, err := c.handshake(ctx, tunnel, target)
	if err != nil {
		return nil, fail(err)
	}
	return conn, nil
}
