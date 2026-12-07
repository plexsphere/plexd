// Package uplink serves the uplink role: a TLS listener that admits only
// CONNECT requests and forwards each one, on the node's first-ranked path
// and never through another uplink Node, to the control plane or a
// destination the pull names. Hosts that cannot reach the control plane
// themselves, such as nodes of a site without egress, reach it through an
// uplink Node of their site.
//
// The control plane assigns the role in the pull's uplink block; the node
// serves it only with the operator's consent, uplink.enabled, and within
// the bounds of its uplink section. The same block lists the uplink Nodes
// a node may reach the control plane through, which Routes hands to the
// client. While a role is served, the node answers mDNS queries for its
// listener on its links, unless uplink.announce is false, so that nodes of
// its site can discover it.
package uplink

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	// MaxAllowedSources is the most allowed_sources entries a configuration
	// holds.
	MaxAllowedSources = 32
	// MaxAccessKeys is the most access_keys entries a configuration holds.
	MaxAccessKeys = 8
)

// Config is the uplink section of the agent configuration: the operator's
// consent to serve a role the pull assigns, and the local bounds of that
// role. AllowedSources, AccessKeys and Announce apply only while a role is
// served; with Enabled false they change nothing. Config is passed as a
// constructor argument: this package reads the secret files in NewServer.
type Config struct {
	// Enabled is the consent to serve a role the pull assigns.
	// Default: false
	Enabled bool `yaml:"enabled"`

	// AllowedSources bound the source ranges the pull admits: a connection
	// is admitted only from an address both allow. Unset or empty means no
	// local bound.
	AllowedSources []string `yaml:"allowed_sources"`

	// AccessKeys are keys the listener accepts beside the pull's.
	AccessKeys []AccessKeyConfig `yaml:"access_keys"`

	// Announce answers mDNS queries for the listener on the node's links
	// while a role is served. Nil means true. It counts only with Enabled.
	// Default: true
	Announce *bool `yaml:"announce"`
}

// AnnounceEnabled reports whether a served role is announced over mDNS:
// true unless announce is false.
func (c *Config) AnnounceEnabled() bool {
	return c.Announce == nil || *c.Announce
}

// AccessKeyConfig is a local access key: its name and the file that holds
// its secret. No secret is written inline.
type AccessKeyConfig struct {
	Name       string `yaml:"name"`
	SecretFile string `yaml:"secret_file"`
}

// Validate checks the section without opening a file: the number of
// sources, that each is a prefix without host bits, the number of keys,
// that each key has a name without ':' that no other key uses, and that
// each names a secret file. A client presents a key as the user-id of
// Proxy-Authorization: Basic, which ends at the first ':'.
func (c *Config) Validate() error {
	if n := len(c.AllowedSources); n > MaxAllowedSources {
		return fmt.Errorf("uplink: config: allowed_sources holds %d entries, at most %d", n, MaxAllowedSources)
	}
	for i, s := range c.AllowedSources {
		if p, err := netip.ParsePrefix(s); err != nil || p.Masked() != p {
			return fmt.Errorf("uplink: config: allowed_sources[%d]: %q is not a prefix without host bits", i, s)
		}
	}
	if n := len(c.AccessKeys); n > MaxAccessKeys {
		return fmt.Errorf("uplink: config: access_keys holds %d entries, at most %d", n, MaxAccessKeys)
	}
	for i, k := range c.AccessKeys {
		switch {
		case k.Name == "":
			return fmt.Errorf("uplink: config: access_keys[%d]: name is required", i)
		case strings.Contains(k.Name, ":"):
			return fmt.Errorf("uplink: config: access_keys[%d]: name %q holds a ':'", i, k.Name)
		}
		for j, other := range c.AccessKeys[:i] {
			if other.Name == k.Name {
				return fmt.Errorf("uplink: config: access_keys[%d]: name %q is already the name of access_keys[%d]", i, k.Name, j)
			}
		}
	}
	for i, k := range c.AccessKeys {
		if k.SecretFile == "" {
			return fmt.Errorf("uplink: config: access_keys[%d]: secret_file is required", i)
		}
	}
	return nil
}
