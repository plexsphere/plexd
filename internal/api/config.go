package api

import (
	"errors"
	"time"
)

// Config holds the configuration for the ControlPlane client.
// Config is passed as a constructor argument: this package reads no
// configuration file, and the only files it opens are the CA bundles that
// LoadRootCAs reads and the proxy's password file.
type Config struct {
	// BaseURL is the control plane API base URL (required).
	// Example: "https://api.plexsphere.com"
	BaseURL string `yaml:"base_url"`

	// TLSInsecureSkipVerify disables TLS certificate verification.
	// WARNING: Only use for development/testing.
	TLSInsecureSkipVerify bool `yaml:"tls_insecure_skip_verify"`

	// TLSCAFile names a PEM file whose certificates the client trusts for the
	// control plane in addition to the host's system roots, so a control plane
	// behind a private CA needs neither that CA in the host's trust store nor
	// disabled verification. NewControlPlane reads it once. Empty means the
	// system roots alone.
	TLSCAFile string `yaml:"tls_ca_file"`

	// ProxyURL is the HTTP proxy every connection of the client goes through,
	// as a CONNECT tunnel: an http or https URL, with the proxy's credentials
	// as its userinfo. It needs an https BaseURL. Empty means a direct
	// connection; HTTPS_PROXY and NO_PROXY are never read.
	ProxyURL string `yaml:"proxy_url"`

	// ProxyCAFile names a PEM file whose certificates the client trusts for an
	// https proxy in addition to the host's system roots. They are not trusted
	// for the control plane, as TLSCAFile's are not for the proxy, and
	// TLSInsecureSkipVerify does not cover the proxy. NewControlPlane reads the
	// file once.
	ProxyCAFile string `yaml:"proxy_ca_file"`

	// ProxyPasswordFile names a file whose content, without trailing line
	// ends, replaces the password in ProxyURL. NewControlPlane reads it once.
	ProxyPasswordFile string `yaml:"proxy_password_file"`

	// ConnectTimeout is the maximum time to wait for a TCP connection.
	// Default: 10s
	ConnectTimeout time.Duration `yaml:"connect_timeout"`

	// RequestTimeout is the maximum time for a complete HTTP request/response cycle.
	// Default: 30s
	RequestTimeout time.Duration `yaml:"request_timeout"`

	// SSEIdleTimeout is the maximum time to wait for any data on the SSE stream
	// before considering the connection stale and reconnecting.
	// Default: 90s
	SSEIdleTimeout time.Duration `yaml:"sse_idle_timeout"`

	// SSEReprobeInterval is how often pull-only delivery re-probes the SSE
	// endpoint after the control plane descoped it.
	// Default: 10m
	SSEReprobeInterval time.Duration `yaml:"sse_reprobe_interval"`
}

// DefaultConnectTimeout is the default TCP connect timeout.
const DefaultConnectTimeout = 10 * time.Second

// DefaultRequestTimeout is the default HTTP request timeout.
const DefaultRequestTimeout = 30 * time.Second

// DefaultSSEIdleTimeout is the default SSE idle timeout.
const DefaultSSEIdleTimeout = 90 * time.Second

// DefaultSSEReprobeInterval is how often pull-only delivery mode re-probes the
// descoped SSE endpoint to detect that it has come back.
const DefaultSSEReprobeInterval = 10 * time.Minute

// ApplyDefaults sets default values for zero-valued fields.
func (c *Config) ApplyDefaults() {
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = DefaultConnectTimeout
	}
	if c.RequestTimeout == 0 {
		c.RequestTimeout = DefaultRequestTimeout
	}
	if c.SSEIdleTimeout == 0 {
		c.SSEIdleTimeout = DefaultSSEIdleTimeout
	}
	if c.SSEReprobeInterval == 0 {
		c.SSEReprobeInterval = DefaultSSEReprobeInterval
	}
}

// Validate checks that required fields are set.
func (c *Config) Validate() error {
	if c.BaseURL == "" {
		return errors.New("api: config: BaseURL is required")
	}
	// The idle timeout is the only bound on an open event stream: the request
	// timeout ends at the response headers, and a negative value would disable
	// the idle reader entirely.
	if c.SSEIdleTimeout < 0 {
		return errors.New("api: config: SSEIdleTimeout must not be negative")
	}
	if c.SSEReprobeInterval < 0 {
		return errors.New("api: config: SSEReprobeInterval must not be negative")
	}
	if c.SSEReprobeInterval != 0 && c.SSEReprobeInterval < time.Second {
		return errors.New("api: config: SSEReprobeInterval must be at least 1s")
	}
	// Naming a CA says which certificates to trust; skipping verification
	// trusts any, so the CA would be silently ignored.
	if c.TLSCAFile != "" && c.TLSInsecureSkipVerify {
		return errors.New("api: config: tls_ca_file and tls_insecure_skip_verify are mutually exclusive")
	}
	return c.validateProxy()
}
