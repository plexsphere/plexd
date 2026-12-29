package agentsettings

import (
	"encoding/json"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The bounds of a delivered stun_servers or ntp_servers list and of a name
// in it, as the contract states them.
const (
	maxServers      = 8
	maxServersBytes = 1024
	maxDNSNameBytes = 253
)

// detailSTUNServers is the detail of a stun_servers member plexd cannot use.
const detailSTUNServers = "not 1 to 8 distinct host:port servers"

// dnsLabelPattern is one label of the host name of a STUN or NTP server:
// the control plane's DNS label pattern.
var dnsLabelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// canonicalSTUNServer reports whether s is a STUN server in the canonical
// form the control plane sends, the form its ParseAgentStunServer returns
// unchanged: host:port with a port of digits only, without a leading zero,
// from 1 to 65535, and a host that is either an IP address or a name. An
// address carries no zone, is not unspecified, loopback, multicast or
// link-local unicast, judged on the address it maps, and is written in its
// canonical text form, an IPv6 address in brackets. A name is 1 to 253
// bytes of lowercase labels, and its last label is not all digits.
func canonicalSTUNServer(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || !validSTUNPort(port) {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		u := addr.Unmap()
		if addr.Zone() != "" || u.IsUnspecified() || u.IsLoopback() || u.IsMulticast() || u.IsLinkLocalUnicast() {
			return false
		}
		if addr.String() != host {
			return false
		}
	} else if !validDNSName(host) {
		return false
	}
	return net.JoinHostPort(host, port) == s
}

// validSTUNPort reports whether port is a decimal number from 1 to 65535
// written with digits only and without a leading zero.
func validSTUNPort(port string) bool {
	if port == "" || port[0] == '0' || strings.Trim(port, "0123456789") != "" {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n <= 65535
}

// validDNSName reports whether name is a lowercase DNS name of 1 to 253
// bytes whose last label is not all digits.
func validDNSName(name string) bool {
	if name == "" || len(name) > maxDNSNameBytes {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if !dnsLabelPattern.MatchString(label) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// decodeSTUNServers decodes a delivered stun_servers: a JSON array of 1 to
// 8 distinct canonical servers, at most 1024 bytes joined by commas. The
// contract's bound of 261 bytes per entry needs no check of its own: a
// canonical server has at most 259.
func decodeSTUNServers(raw json.RawMessage) ([]string, bool) {
	return decodeServers(raw, canonicalSTUNServer)
}

// decodeServers decodes a delivered list of servers, which validServers
// checks. plexd takes each entry as it is: the control plane always sends
// the canonical form.
func decodeServers(raw json.RawMessage, canonical func(string) bool) ([]string, bool) {
	var servers []string
	if err := json.Unmarshal(raw, &servers); err != nil {
		return nil, false
	}
	if !validServers(servers, canonical) {
		return nil, false
	}
	return servers, true
}

// validServers reports whether servers holds 1 to 8 distinct entries
// canonical accepts, at most 1024 bytes joined by commas.
func validServers(servers []string, canonical func(string) bool) bool {
	if len(servers) < 1 || len(servers) > maxServers {
		return false
	}
	for i, s := range servers {
		if !canonical(s) || slices.Contains(servers[:i], s) {
			return false
		}
	}
	return len(strings.Join(servers, ",")) <= maxServersBytes
}

// reportableSTUNServers reports whether the report can carry list as the
// value of stun_servers: at least one entry, every entry canonical, and at
// most 1024 bytes joined by commas. The number of servers is not bounded,
// because the list in force can be the host's own. An empty list, which a
// host with nat.enabled: false may set, would join to an empty value the
// control plane refuses.
func reportableSTUNServers(list []string) bool {
	if len(list) == 0 {
		return false
	}
	for _, s := range list {
		if !canonicalSTUNServer(s) {
			return false
		}
	}
	return len(strings.Join(list, ",")) <= maxServersBytes
}
