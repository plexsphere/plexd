package api

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// Config holds the configuration for the ControlPlane client.
// Config is passed as a constructor argument: this package reads no
// configuration file, and the only files it opens are the CA bundles that
// LoadRootCAs reads, the proxy's password file and the secret files of the
// uplink access keys.
type Config struct {
	// BaseURL is the control plane API base URL (required).
	// Example: "https://api.plexsphere.com"
	BaseURL string `yaml:"base_url"`

	// TLSInsecureSkipVerify disables TLS certificate verification. It cannot
	// be used with ProxyURL, Uplinks or a Discovery explicitly enabled, and
	// neither the pull's nor the discovered uplink Nodes are ranked while it
	// is set.
	// WARNING: Only use for development/testing.
	TLSInsecureSkipVerify bool `yaml:"tls_insecure_skip_verify"`

	// TLSCAFile names a PEM file whose certificates the client trusts for the
	// control plane in addition to the host's system roots, so a control plane
	// behind a private CA needs neither that CA in the host's trust store nor
	// disabled verification. NewControlPlane reads it once. Empty means the
	// system roots alone.
	TLSCAFile string `yaml:"tls_ca_file"`

	// ProxyURL is the HTTP proxy the client reaches the control plane
	// through, as a CONNECT tunnel, in place of a direct connection: an http
	// or https URL, with the proxy's credentials as its userinfo. It needs an
	// https BaseURL. Uplink Nodes are ranked after it. Empty means a direct
	// connection; HTTPS_PROXY and NO_PROXY are never read.
	ProxyURL string `yaml:"proxy_url"`

	// ProxyCAFile names a PEM file whose certificates the client trusts for an
	// https proxy in addition to the host's system roots. They are not trusted
	// for the control plane, as TLSCAFile's are not for the proxy. A proxy
	// cannot be used with TLSInsecureSkipVerify. NewControlPlane reads the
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

	// Uplinks are uplink Nodes the client may reach the control plane
	// through, ranked with those the pull lists after the direct connection
	// or the proxy. They need an https BaseURL and cannot be used with
	// TLSInsecureSkipVerify. At most MaxUplinks.
	Uplinks []UplinkConfig `yaml:"uplinks"`

	// PinnedKeys are pins of keys in the control plane's certificate chain:
	// each the SHA-256 of a certificate's SubjectPublicKeyInfo in padded
	// standard base64, 44 characters, the form of an uplink fingerprint.
	// With any, the client accepts a TLS session with the control plane's
	// host and port only when a certificate of a chain it verified carries a
	// pinned key, on every path. They need an https BaseURL and cannot be
	// used with TLSInsecureSkipVerify. Empty means no pins. At most
	// MaxPinnedKeys.
	PinnedKeys []string `yaml:"pinned_keys"`

	// Discovery turns the discovery of uplink Nodes on or off: when every
	// ranked path has failed, the client looks for uplink Nodes with DNS-SD
	// in the host's search domains and with mDNS on its links, and ranks
	// them after every other route. It is on unless Enabled is false, and
	// it does nothing without an https BaseURL or with
	// TLSInsecureSkipVerify; see DiscoveryActive.
	Discovery DiscoveryConfig `yaml:"discovery"`
}

// DiscoveryConfig is the api.discovery block.
type DiscoveryConfig struct {
	// Enabled turns the discovery of uplink Nodes off when false; nil means
	// on. An explicit true is refused beside TLSInsecureSkipVerify and with
	// a BaseURL that is not https.
	Enabled *bool `yaml:"enabled"`
}

// IsEnabled reports whether discovery is enabled: Enabled is unset or true.
func (d DiscoveryConfig) IsEnabled() bool {
	return d.Enabled == nil || *d.Enabled
}

// DiscoveryActive reports whether the client discovers uplink Nodes:
// discovery is enabled and possible; see DiscoveryPossible.
func (c *Config) DiscoveryActive() bool {
	return c.Discovery.IsEnabled() && c.DiscoveryPossible()
}

// DiscoveryPossible reports whether the client can discover uplink Nodes,
// whether or not discovery is enabled: the base URL is https and the
// certificate verification is on. Without verification a discovered uplink
// Node would hold the TLS session, and an http control plane would be
// spoken to in the clear through it.
func (c *Config) DiscoveryPossible() bool {
	if c.TLSInsecureSkipVerify {
		return false
	}
	base, err := url.Parse(c.BaseURL)
	return err == nil && base.Scheme == "https"
}

// UplinkConfig is an uplink Node of the local configuration, as the pull's
// uplinks list names one: the node, the addresses to dial in order, the
// listener's port, the priority (lower first), the fingerprint of the
// listener's key, and the access key to present, nil for none.
type UplinkConfig struct {
	// NodeID is the uplink Node's id, a UUID in any letter case.
	NodeID string `yaml:"node_id"`
	// Addresses are 1 to MaxUplinkAddresses IP literals or host names.
	Addresses []string `yaml:"addresses"`
	// Port is the listener's TCP port.
	Port int `yaml:"port"`
	// Priority is 0 to 65535; nil means DefaultUplinkPriority.
	Priority *int `yaml:"priority"`
	// Fingerprint is the SHA-256 of the listener key's SubjectPublicKeyInfo
	// in padded standard base64, 44 characters, as the pull carries it.
	Fingerprint string `yaml:"fingerprint"`
	// AccessKey is the key to present; nil presents none.
	AccessKey *UplinkAccessKeyConfig `yaml:"access_key"`
}

// UplinkAccessKeyConfig is an access key to present to an uplink Node: its
// name and the file that holds its secret. No secret is written inline.
type UplinkAccessKeyConfig struct {
	Name       string `yaml:"name"`
	SecretFile string `yaml:"secret_file"`
}

const (
	// MaxUplinks is the most uplinks entries a configuration holds, as the
	// pull's list holds at most 16.
	MaxUplinks = 16
	// MaxUplinkAddresses is the most addresses an uplinks entry holds.
	MaxUplinkAddresses = 8
	// DefaultUplinkPriority is the priority of an uplinks entry without one.
	DefaultUplinkPriority = 100
	// MaxPinnedKeys is the most pinned_keys entries a configuration holds,
	// as the control plane publishes at most 8 pins.
	MaxPinnedKeys = 8
)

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
	// Without verification, whatever sits on the path holds the TLS session
	// with the control plane: a proxy or an uplink Node could then read and
	// change every request, NSK bearer included.
	if c.TLSInsecureSkipVerify && c.ProxyURL != "" {
		return errors.New("api: config: tls_insecure_skip_verify cannot be used with proxy_url")
	}
	if c.TLSInsecureSkipVerify && len(c.Uplinks) > 0 {
		return errors.New("api: config: tls_insecure_skip_verify cannot be used with uplinks")
	}
	if err := c.validatePinnedKeys(); err != nil {
		return err
	}
	if err := c.validateProxy(); err != nil {
		return err
	}
	if err := c.validateUplinks(); err != nil {
		return err
	}
	return c.validateDiscovery()
}

// validateDiscovery refuses an explicit enabled: true where discovery could
// not run, so the configuration does not promise what the client will not
// do. Left unset, discovery stays inert in those cases; see DiscoveryActive.
func (c *Config) validateDiscovery() error {
	if e := c.Discovery.Enabled; e == nil || !*e {
		return nil
	}
	if c.TLSInsecureSkipVerify {
		return errors.New("api: config: tls_insecure_skip_verify cannot be used with discovery")
	}
	if base, err := url.Parse(c.BaseURL); err != nil || base.Scheme != "https" {
		return errors.New("api: config: discovery needs an https base_url")
	}
	return nil
}

// validatePinnedKeys checks the pinned_keys entries. A pin is matched only
// against a chain the client verified, so it needs verification on, and an
// http base URL has no chain at all.
func (c *Config) validatePinnedKeys() error {
	if n := len(c.PinnedKeys); n > MaxPinnedKeys {
		return fmt.Errorf("api: config: pinned_keys holds %d entries, at most %d", n, MaxPinnedKeys)
	}
	for i, pin := range c.PinnedKeys {
		if _, err := ParseUplinkFingerprint(pin); err != nil {
			return fmt.Errorf("api: config: pinned_keys[%d]: %w", i, err)
		}
	}
	// Every entry is in the one encoding ParseUplinkFingerprint accepts, so
	// equal keys are equal strings.
	for i, pin := range c.PinnedKeys {
		if j := slices.Index(c.PinnedKeys[:i], pin); j >= 0 {
			return fmt.Errorf("api: config: pinned_keys[%d]: already pinned_keys[%d]", i, j)
		}
	}
	if len(c.PinnedKeys) == 0 {
		return nil
	}
	if base, err := url.Parse(c.BaseURL); err != nil || base.Scheme != "https" {
		return errors.New("api: config: pinned_keys need an https base_url")
	}
	if c.TLSInsecureSkipVerify {
		return errors.New("api: config: pinned_keys and tls_insecure_skip_verify are mutually exclusive")
	}
	return nil
}

// validateUplinks checks the uplinks entries without opening a file.
func (c *Config) validateUplinks() error {
	if n := len(c.Uplinks); n > MaxUplinks {
		return fmt.Errorf("api: config: uplinks holds %d entries, at most %d", n, MaxUplinks)
	}
	if len(c.Uplinks) == 0 {
		return nil
	}
	// A plain-HTTP control plane would be spoken to in the clear through
	// the uplink Node, bearer token included.
	if base, err := url.Parse(c.BaseURL); err != nil || base.Scheme != "https" {
		return errors.New("api: config: uplinks need an https base_url")
	}
	for i, u := range c.Uplinks {
		// The id may be written in either letter case; the client
		// lowercases it.
		if !isCanonicalUUID(strings.ToLower(u.NodeID)) {
			return fmt.Errorf("api: config: uplinks[%d]: node_id %q is not a UUID", i, u.NodeID)
		}
		for j, other := range c.Uplinks[:i] {
			if strings.EqualFold(other.NodeID, u.NodeID) {
				return fmt.Errorf("api: config: uplinks[%d]: node_id %q is already the node_id of uplinks[%d]", i, u.NodeID, j)
			}
		}
		if n := len(u.Addresses); n < 1 || n > MaxUplinkAddresses {
			return fmt.Errorf("api: config: uplinks[%d]: addresses holds %d entries, want 1 to %d", i, n, MaxUplinkAddresses)
		}
		for j, a := range u.Addresses {
			if !ValidUplinkAddress(a) {
				return fmt.Errorf("api: config: uplinks[%d]: addresses[%d]: %q is not an IP literal or a host name", i, j, a)
			}
		}
		if u.Port < 1 || u.Port > 65535 {
			return fmt.Errorf("api: config: uplinks[%d]: port %d is not 1 to 65535", i, u.Port)
		}
		if u.Priority != nil && (*u.Priority < 0 || *u.Priority > 65535) {
			return fmt.Errorf("api: config: uplinks[%d]: priority %d is not 0 to 65535", i, *u.Priority)
		}
		if _, err := ParseUplinkFingerprint(u.Fingerprint); err != nil {
			return fmt.Errorf("api: config: uplinks[%d]: fingerprint: %w", i, err)
		}
		if k := u.AccessKey; k != nil {
			switch {
			case k.Name == "":
				return fmt.Errorf("api: config: uplinks[%d]: access_key: name is required", i)
			case strings.Contains(k.Name, ":"):
				return fmt.Errorf("api: config: uplinks[%d]: access_key: name %q holds a ':'", i, k.Name)
			case k.SecretFile == "":
				return fmt.Errorf("api: config: uplinks[%d]: access_key: secret_file is required", i)
			}
		}
	}
	return nil
}

// errUplinkFingerprint is the error of ParseUplinkFingerprint.
var errUplinkFingerprint = errors.New("not 44 characters of padded standard base64 of 32 bytes")

// ParseUplinkFingerprint returns the 32 bytes of an uplink listener's
// fingerprint: 44 characters of padded standard base64, the form the pull
// carries and curl's --pinnedpubkey sha256// takes. The unpadded and the
// URL-safe forms are refused.
func ParseUplinkFingerprint(s string) ([32]byte, error) {
	var fp [32]byte
	if len(s) != 44 {
		return fp, errUplinkFingerprint
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(fp) || base64.StdEncoding.EncodeToString(b) != s {
		return fp, errUplinkFingerprint
	}
	copy(fp[:], b)
	return fp, nil
}

// ValidUplinkAddress reports whether s is an address an uplinks entry may
// name: an IP literal without a zone or brackets, or a host name of 1 to
// 253 bytes of letters, digits, '-' and '.' that starts and ends with a
// letter or a digit.
func ValidUplinkAddress(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == ""
	}
	if len(s) < 1 || len(s) > 253 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		switch {
		case alnum:
		case (c == '-' || c == '.') && i > 0 && i < len(s)-1:
		default:
			return false
		}
	}
	return true
}

// ValidUplinkAccessKeySecret reports whether s is a secret the control
// plane issues for an uplink access key: 32 to 256 bytes, each a printable
// ASCII character other than space, 0x21 to 0x7E.
func ValidUplinkAccessKeySecret(s []byte) bool {
	if len(s) < 32 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// ReadUplinkAccessKeySecretFile returns the access key secret in the file
// at path, without trailing line ends. A file whose content is no valid
// secret is an error that names the path and never the content.
func ReadUplinkAccessKeySecretFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	secret := []byte(strings.TrimRight(string(data), "\r\n"))
	clear(data)
	if !ValidUplinkAccessKeySecret(secret) {
		return "", fmt.Errorf("%s holds no secret of 32 to 256 bytes of 0x21 to 0x7E", path)
	}
	return string(secret), nil
}
