package dnssd

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/idna"

	"github.com/plexsphere/plexd/internal/api"
)

// ServiceType is the DNS-SD service type of uplink Nodes. Under a browse
// domain D, the PTR records of ServiceType.D. name the instances, and each
// instance holds an SRV record with the listener's port and host and a TXT
// record with the node id, the fingerprint and the control-plane hint.
const ServiceType = "_plexd-uplink._tcp"

// The sources a Record comes from.
const (
	// sourceDNS is a record the browse found in the site's DNS.
	sourceDNS = "dns"
	// sourceMDNS is a record an uplink Node answered with on a local link.
	sourceMDNS = "mdns"
)

// The reasons a browse skips an instance, which the Debug line
// "uplink discovery: record skipped" carries.
const (
	reasonNoSRV         = "no SRV record"
	reasonNoTXT         = "no TXT record"
	reasonPortZero      = "port 0"
	reasonNoTarget      = "no target"
	reasonTargetNotHost = "target is not a host name"
	reasonBadID         = "id missing or not a UUID"
	reasonBadFP         = "fp missing or malformed"
	reasonNoAddress     = "no usable address"
)

// Service is what a responder answers for: the uplink Node that a serving
// node announces on its links.
type Service struct {
	// NodeID is the node's own id, a lowercase UUID. The instance name and
	// the host name the records carry derive from it.
	NodeID string
	// Port is the listener's TCP port, which the SRV record carries.
	Port int
	// Fingerprint is the listener's fingerprint in the form the status
	// report names it, 44 characters of padded standard base64, which the
	// TXT record carries as fp.
	Fingerprint string
	// ControlPlane is the control plane's host:port as ControlPlaneHint
	// returns it, which the TXT record carries as cp.
	ControlPlane string
	// Addresses are the addresses the node's status report names, which
	// the A and AAAA records of the host name carry.
	Addresses []netip.Addr
}

// Record is a valid record of an uplink Node that a browse found.
type Record struct {
	// Source is where the record came from: "dns" for the site's DNS and
	// "mdns" for an answer on a local link.
	Source string
	// Instance is the instance's name without its trailing dot, such as
	// "a._plexd-uplink._tcp.site.example".
	Instance string
	// NodeID is the TXT record's id, lowercased.
	NodeID string
	// Addresses are what the uplink dial connects to: the SRV target
	// without its trailing dot for a dns record, which the dial resolves,
	// and IP literals for an mdns record.
	Addresses []string
	// Port, Priority and Weight are the SRV record's.
	Port, Priority, Weight int
	// Fingerprint is the bytes of the TXT record's fp.
	Fingerprint [32]byte
	// ControlPlane is the TXT record's cp, the host:port of the control
	// plane the uplink Node forwards to, or empty when the record names
	// none.
	ControlPlane string
}

// ControlPlaneHint returns the cp an uplink Node publishes for the control
// plane at baseURL: the URL's host, in the ASCII form a certificate names
// when it holds other characters and as it is when that form cannot be
// computed, lowercased and joined with the URL's port. Without a port in
// the URL the port is 443 for https and 80 for any other scheme. It is the
// address the control-plane client dials for baseURL, up to letter case,
// so a discoverer compares the two with strings.EqualFold. A URL without a
// host, the empty string included, is an error.
func ControlPlaneHint(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("dnssd: base_url: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("dnssd: base_url %q names no host", baseURL)
	}
	if strings.IndexFunc(host, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 {
		if ascii, err := idna.Lookup.ToASCII(host); err == nil {
			host = ascii
		}
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(strings.ToLower(host), port), nil
}

// parseTXT reads the strings of an instance's TXT record as RFC 6763 §6.4
// has it: keys compare case-insensitively, the first string of a key wins,
// and a string without '=' and a key plexd does not know are ignored. It
// returns the id, lowercased, the fingerprint's bytes and the cp, which is
// optional and kept as it is. A missing id, or one that is not a UUID,
// gives reasonBadID; a missing fp, or one that api.ParseUplinkFingerprint
// refuses, gives reasonBadFP. The reason is empty for a valid record.
func parseTXT(txt []string) (id string, fp [32]byte, cp string, reason string) {
	var rawID, rawFP string
	var haveID, haveFP, haveCP bool
	for _, s := range txt {
		key, value, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(key, "id"):
			if !haveID {
				rawID, haveID = value, true
			}
		case strings.EqualFold(key, "fp"):
			if !haveFP {
				rawFP, haveFP = value, true
			}
		case strings.EqualFold(key, "cp"):
			if !haveCP {
				cp, haveCP = value, true
			}
		}
	}
	id, ok := lowerUUID(rawID)
	if !haveID || !ok {
		return "", [32]byte{}, "", reasonBadID
	}
	fp, err := api.ParseUplinkFingerprint(rawFP)
	if !haveFP || err != nil {
		return "", [32]byte{}, "", reasonBadFP
	}
	return id, fp, cp, ""
}

// lowerUUID returns s lowercased and reports whether it is then a UUID in
// its 36-character text form: hex digits in groups of 8, 4, 4, 4 and 12,
// joined by '-'.
func lowerUUID(s string) (string, bool) {
	s = strings.ToLower(s)
	if len(s) != 36 {
		return "", false
	}
	for i := range len(s) {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return "", false
			}
		}
	}
	return s, true
}

// newRecord returns the Record of instance, the instance's name without its
// trailing dot, from the records a browse through source found for it: its
// SRV records srvs and its TXT records txts in the order they arrived, of
// which the first of each counts. addresses returns the addresses to dial
// for the SRV target, which it gets without its trailing dot.
//
// When the instance gives no valid record, newRecord returns the reason
// instead, checked in this order: no SRV record, no TXT record, SRV port 0,
// the target "." (no target), a target api.ValidUplinkAddress refuses, the
// TXT record's id, its fp, and no address to dial.
func newRecord(source, instance string, srvs []dnsmessage.SRVResource, txts []dnsmessage.TXTResource, addresses func(target string) []string) (Record, string) {
	if len(srvs) == 0 {
		return Record{}, reasonNoSRV
	}
	if len(txts) == 0 {
		return Record{}, reasonNoTXT
	}
	srv := srvs[0]
	if srv.Port == 0 {
		return Record{}, reasonPortZero
	}
	target := strings.TrimSuffix(srv.Target.String(), ".")
	if target == "" {
		return Record{}, reasonNoTarget
	}
	if !api.ValidUplinkAddress(target) {
		return Record{}, reasonTargetNotHost
	}
	id, fp, cp, reason := parseTXT(txts[0].TXT)
	if reason != "" {
		return Record{}, reason
	}
	addrs := addresses(target)
	if len(addrs) == 0 {
		return Record{}, reasonNoAddress
	}
	return Record{
		Source:       source,
		Instance:     instance,
		NodeID:       id,
		Addresses:    addrs,
		Port:         int(srv.Port),
		Priority:     int(srv.Priority),
		Weight:       int(srv.Weight),
		Fingerprint:  fp,
		ControlPlane: cp,
	}, ""
}

// logSkipped logs at Debug that the browse through source skipped
// instance, the instance's name without its trailing dot, for reason.
func logSkipped(logger *slog.Logger, source, instance, reason string) {
	logger.Debug("uplink discovery: record skipped", "source", source, "instance", instance, "reason", reason)
}

// The most resolvers and browse domains the browse takes from the host's
// resolver configuration: three servers, as many as glibc asks, and six
// domains.
const (
	maxResolvers = 3
	maxDomains   = 6
)

// resolverConfig is what the unicast browse reads from the host's resolver
// configuration: the servers it asks, in order, and the domains it browses,
// in order, each lowercased and without its trailing dot.
type resolverConfig struct {
	servers []netip.AddrPort
	domains []string
}

// readResolvers returns the host's resolver configuration, leaving out the
// mesh interface named meshInterface where the platform names interfaces.
// The package's tests replace it, so no test reads this host's resolvers.
var readResolvers = systemResolvers

// browseDomains returns the domains to browse from search, the host's
// search domains in their order. Each is lowercased and loses a trailing
// dot. It is dropped when it is then empty, local or a name under .local,
// which mDNS covers, a repeat, or not a DNS name validDomain accepts. At
// most maxDomains are kept.
func browseDomains(search []string) []string {
	var domains []string
	for _, d := range search {
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		if d == "local" || strings.HasSuffix(d, ".local") || !validDomain(d) || slices.Contains(domains, d) {
			continue
		}
		domains = append(domains, d)
		if len(domains) == maxDomains {
			break
		}
	}
	return domains
}

// validDomain reports whether name is a DNS name the browse asks under: at
// most 253 bytes of labels joined by '.', each 1 to 63 letters, digits, '-'
// and '_'. The empty name is none.
func validDomain(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}
