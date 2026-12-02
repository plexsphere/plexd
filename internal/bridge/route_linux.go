//go:build linux

package bridge

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/vishvananda/netlink"
)

// natTableName is the nftables table name used by plexd for bridge NAT masquerade.
const natTableName = "plexd-nat"

// natChainName is the nftables chain name for postrouting NAT masquerade.
const natChainName = "postrouting"

// meshNATTableName is the nftables table that holds the mesh source rewrites.
// It is a table of its own because AddNATMasquerade flushes the chain of
// natTableName and RemoveNATMasquerade deletes that table whole, so the
// table cannot hold a second translation.
const meshNATTableName = "plexd-mesh-nat"

// meshNATChainName is the chain of meshNATTableName that holds the rewrites.
const meshNATChainName = "postrouting"

// NetlinkRouteController implements RouteController using Linux netlink for
// route management, sysctl for IP forwarding, and nftables for NAT masquerade.
// It implements MeshSourceRewriter through nftables as well, and TransitFlag
// through the same per-interface forwarding sysctl as EnableForwarding, which
// ProbeTransit reads when it cannot write it.
type NetlinkRouteController struct {
	logger *slog.Logger

	// mu guards raised.
	mu sync.Mutex
	// raised holds every interface whose forwarding switch RaiseTransit
	// found at 0 and wrote 1 to, and RestoreTransit has not put back yet.
	raised map[string]bool
}

// Compile-time checks that NetlinkRouteController implements
// MeshSourceRewriter and TransitFlag.
var (
	_ MeshSourceRewriter = (*NetlinkRouteController)(nil)
	_ TransitFlag        = (*NetlinkRouteController)(nil)
)

// NewNetlinkRouteController returns a new NetlinkRouteController.
func NewNetlinkRouteController(logger *slog.Logger) *NetlinkRouteController {
	return &NetlinkRouteController{logger: logger}
}

// EnableForwarding enables IPv4 forwarding for the given interfaces via sysctl.
func (c *NetlinkRouteController) EnableForwarding(meshIface, accessIface string) error {
	for _, iface := range []string{meshIface, accessIface} {
		if err := setSysctl(iface, "1"); err != nil {
			return fmt.Errorf("bridge: enable forwarding: %w", err)
		}
	}

	c.logger.Debug("IP forwarding enabled",
		"component", "bridge",
		"mesh_iface", meshIface,
		"access_iface", accessIface,
	)
	return nil
}

// DisableForwarding disables IPv4 forwarding for the given interfaces via sysctl.
func (c *NetlinkRouteController) DisableForwarding(meshIface, accessIface string) error {
	for _, iface := range []string{meshIface, accessIface} {
		if err := setSysctl(iface, "0"); err != nil {
			return fmt.Errorf("bridge: disable forwarding: %w", err)
		}
	}

	c.logger.Debug("IP forwarding disabled",
		"component", "bridge",
		"mesh_iface", meshIface,
		"access_iface", accessIface,
	)
	return nil
}

// validateIfaceName checks that the interface name is safe for use in filesystem paths.
// It rejects names containing path traversal characters.
func validateIfaceName(name string) error {
	for _, c := range name {
		if c == '/' || c == '.' || c == '\x00' {
			return fmt.Errorf("bridge: invalid interface name %q: contains prohibited character", name)
		}
	}
	if name == "" {
		return fmt.Errorf("bridge: invalid interface name: empty")
	}
	return nil
}

// setSysctl writes a value to the per-interface IPv4 forwarding sysctl.
func setSysctl(iface, value string) error {
	if err := validateIfaceName(iface); err != nil {
		return err
	}
	path := forwardingPath(iface)
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		return fmt.Errorf("sysctl %s: %w", path, err)
	}
	return nil
}

// procSysIPv4Conf is the directory of the per-interface IPv4 sysctls. It is
// a variable so a test can point it at a directory of its own.
var procSysIPv4Conf = "/proc/sys/net/ipv4/conf"

// forwardingPath returns the path of the IPv4 forwarding sysctl of iface,
// net.ipv4.conf.<iface>.forwarding. The kernel resolves /proc/sys/net in the
// network namespace of the calling thread.
func forwardingPath(iface string) string {
	return fmt.Sprintf("%s/%s/forwarding", procSysIPv4Conf, iface)
}

// readSwitch reads the forwarding switch at path as an integer. It returns
// the error of the read or of the parse unwrapped.
func readSwitch(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

// ProbeTransit reports whether iface can forward what arrives on it, and
// changes nothing. It implements TransitFlag. It validates the name and
// opens the sysctl file for writing without writing to it: a successful open
// answers TransitWritable. The open fails on a read-only /proc/sys, as in a
// container, without the privilege the kernel asks for the write, and for an
// interface that does not exist. A missing file is returned as an error
// without a read. After any other failed open it reads the switch: a value
// other than 0 answers TransitAlreadyOn, since the switch already forwards
// and RaiseTransit would write nothing, and 0 or a failed read is returned
// as an error, so plexd never declares forwarding it cannot deliver. It
// records no raise. Errors read "bridge: transit forwarding: ...", and one
// after a failed open ends with ", and the switch reads 0" or ", and sysctl
// <path>: <cause>".
func (c *NetlinkRouteController) ProbeTransit(iface string) (TransitProbe, error) {
	if err := validateIfaceName(iface); err != nil {
		return 0, fmt.Errorf("bridge: transit forwarding: %w", err)
	}
	path := forwardingPath(iface)
	f, openErr := os.OpenFile(path, os.O_WRONLY, 0)
	if openErr == nil {
		if err := f.Close(); err != nil {
			return 0, fmt.Errorf("bridge: transit forwarding: %w", err)
		}
		return TransitWritable, nil
	}
	if errors.Is(openErr, fs.ErrNotExist) {
		return 0, fmt.Errorf("bridge: transit forwarding: %w", openErr)
	}
	value, readErr := readSwitch(path)
	if readErr != nil {
		return 0, fmt.Errorf("bridge: transit forwarding: %w, and sysctl %s: %w", openErr, path, readErr)
	}
	if value == 0 {
		return 0, fmt.Errorf("bridge: transit forwarding: %w, and the switch reads 0", openErr)
	}
	return TransitAlreadyOn, nil
}

// RaiseTransit makes iface forward what arrives on it. It implements
// TransitFlag. It reads the forwarding switch of iface: at 0 it writes 1 and
// records the raise, at any other value it changes nothing and records
// nothing. An interface already recorded as raised stays recorded, so a
// second raise does not lose the first. Only the per-interface switch
// changes; net.ipv4.conf.all.forwarding stays as the host set it, and with
// it the switch of every other interface.
//
// On a bridge, whose Setup set the switch of the mesh interface through
// EnableForwarding, the raise reads 1 and writes nothing, and the restore
// that follows writes nothing either, so bridge mode keeps forwarding. A
// plexd that is killed leaves a raised switch behind; the next run reads 1,
// cannot tell it from one the host or bridge mode set, and never lowers it.
// Errors read "bridge: transit forwarding: ...".
func (c *NetlinkRouteController) RaiseTransit(iface string) error {
	if err := validateIfaceName(iface); err != nil {
		return fmt.Errorf("bridge: transit forwarding: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	path := forwardingPath(iface)
	value, err := readSwitch(path)
	if err != nil {
		return fmt.Errorf("bridge: transit forwarding: sysctl %s: %w", path, err)
	}
	if value != 0 {
		c.logger.Debug("transit forwarding already enabled, left as it is",
			"component", "bridge",
			"interface", iface,
		)
		return nil
	}
	if err := setSysctl(iface, "1"); err != nil {
		return fmt.Errorf("bridge: transit forwarding: %w", err)
	}
	if c.raised == nil {
		c.raised = make(map[string]bool)
	}
	c.raised[iface] = true
	c.logger.Debug("transit forwarding enabled",
		"component", "bridge",
		"interface", iface,
	)
	return nil
}

// RestoreTransit puts back what RaiseTransit changed on iface. It implements
// TransitFlag. After a recorded raise it writes 0 and forgets the raise;
// otherwise it does nothing, so a switch the host or bridge mode raised
// stays raised. A failed write keeps the record, so the next call writes
// again. Errors read "bridge: transit forwarding: ...".
func (c *NetlinkRouteController) RestoreTransit(iface string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.raised[iface] {
		return nil
	}
	if err := setSysctl(iface, "0"); err != nil {
		return fmt.Errorf("bridge: transit forwarding: %w", err)
	}
	delete(c.raised, iface)
	c.logger.Debug("transit forwarding restored",
		"component", "bridge",
		"interface", iface,
	)
	return nil
}

// routeProtocol marks the routes AddRoute installs, so that RemoveRoute
// deletes only those. The kernel deletes an IPv4 route only when the request
// names its protocol or none, and its own routes, such as the route to an
// interface's network, carry the kernel protocol.
const routeProtocol = netlink.RouteProtocol(syscall.RTPROT_STATIC)

// AddRoute adds a route for the given CIDR subnet via the given interface.
// Idempotent: adding an existing route returns nil.
func (c *NetlinkRouteController) AddRoute(subnet, iface string) error {
	_, dst, err := net.ParseCIDR(subnet)
	if err != nil {
		return fmt.Errorf("bridge: add route: parse CIDR %q: %w", subnet, err)
	}

	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("bridge: add route: lookup interface %q: %w", iface, err)
	}

	route := &netlink.Route{
		Dst:       dst,
		LinkIndex: link.Attrs().Index,
		Scope:     netlink.SCOPE_LINK,
		Protocol:  routeProtocol,
	}

	if err := netlink.RouteAdd(route); err != nil {
		// EEXIST means the route already exists — idempotent success.
		if errors.Is(err, syscall.EEXIST) {
			c.logger.Debug("route already exists, idempotent success",
				"component", "bridge",
				"subnet", subnet,
				"interface", iface,
			)
			return nil
		}
		return fmt.Errorf("bridge: add route %q via %q: %w", subnet, iface, err)
	}

	c.logger.Debug("route added",
		"component", "bridge",
		"subnet", subnet,
		"interface", iface,
	)
	return nil
}

// RemoveRoute removes the route for the given CIDR subnet via the given interface.
// Idempotent: removing a non-existent route returns nil.
func (c *NetlinkRouteController) RemoveRoute(subnet, iface string) error {
	_, dst, err := net.ParseCIDR(subnet)
	if err != nil {
		return fmt.Errorf("bridge: remove route: parse CIDR %q: %w", subnet, err)
	}

	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("bridge: remove route: lookup interface %q: %w", iface, err)
	}

	// The scope and the protocol are the ones AddRoute installs. The kernel
	// deletes an IPv4 route only when the request names its scope or none,
	// and netlink sends a zero Scope as the universe scope, which no
	// link-scope route matches: the delete then answered ESRCH, which reads
	// as a route already gone. The protocol keeps the delete off a route
	// plexd did not add, the kernel's route to the interface's own network
	// above all, which AddRoute meets as EEXIST.
	route := &netlink.Route{
		Dst:       dst,
		LinkIndex: link.Attrs().Index,
		Scope:     netlink.SCOPE_LINK,
		Protocol:  routeProtocol,
	}

	if err := netlink.RouteDel(route); err != nil {
		// ESRCH means the route does not exist — idempotent success.
		if errors.Is(err, syscall.ESRCH) {
			c.logger.Debug("route not found, idempotent success",
				"component", "bridge",
				"subnet", subnet,
				"interface", iface,
			)
			return nil
		}
		return fmt.Errorf("bridge: remove route %q via %q: %w", subnet, iface, err)
	}

	c.logger.Debug("route removed",
		"component", "bridge",
		"subnet", subnet,
		"interface", iface,
	)
	return nil
}

// AddNATMasquerade configures NAT masquerading on the given interface using nftables.
// Creates a postrouting chain with a masquerade rule matching traffic on the interface.
// Idempotent: re-adding an existing masquerade is a no-op (table/chain are re-added atomically).
func (c *NetlinkRouteController) AddNATMasquerade(iface string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("bridge: add NAT masquerade: %w", err)
	}

	table := conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyIPv4,
		Name:   natTableName,
	})

	chain := conn.AddChain(&nftables.Chain{
		Name:     natChainName,
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	})

	// Flush existing rules in the chain to make this idempotent.
	conn.FlushChain(chain)

	// Match outgoing interface name and apply masquerade.
	// nft equivalent: oifname "eth1" masquerade
	ifaceData := ifaceNameBytes(iface)
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     ifaceData,
			},
			&expr.Counter{},
			&expr.Masq{},
		},
	})

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("bridge: add NAT masquerade on %q: %w", iface, err)
	}

	c.logger.Debug("NAT masquerade configured",
		"component", "bridge",
		"interface", iface,
	)
	return nil
}

// RemoveNATMasquerade removes NAT masquerading from the given interface by
// deleting the plexd-nat nftables table.
// Idempotent: removing a non-existent table returns nil.
func (c *NetlinkRouteController) RemoveNATMasquerade(iface string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("bridge: remove NAT masquerade: %w", err)
	}

	// List tables to find our NAT table. If it doesn't exist, return nil.
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return fmt.Errorf("bridge: remove NAT masquerade: list tables: %w", err)
	}

	for _, t := range tables {
		if t.Name == natTableName {
			conn.DelTable(t)
			if err := conn.Flush(); err != nil {
				return fmt.Errorf("bridge: remove NAT masquerade on %q: %w", iface, err)
			}
			c.logger.Debug("NAT masquerade removed",
				"component", "bridge",
				"interface", iface,
			)
			return nil
		}
	}

	// Table does not exist — idempotent success.
	c.logger.Debug("NAT masquerade table not found, idempotent success",
		"component", "bridge",
		"interface", iface,
	)
	return nil
}

// AddMeshSourceRewrite masquerades packets that arrive on fromIface and leave
// through meshIface, which gives them the address of meshIface. The rule lives
// in the IPv4 table plexd-mesh-nat, in the chain postrouting (type nat, hook
// postrouting, priority srcnat); both are added when they are missing. The
// rule carries fromIface as a comment in its user data, by which
// RemoveMeshSourceRewrite finds it again.
// Idempotent: a rule that carries fromIface is left alone, whatever meshIface
// it names.
func (c *NetlinkRouteController) AddMeshSourceRewrite(fromIface, meshIface string) error {
	// ifaceNameBytes panics on a name that does not fit IFNAMSIZ with its
	// terminator; no kernel interface carries such a name.
	for _, name := range []string{fromIface, meshIface} {
		if name == "" || len(name) >= syscall.IFNAMSIZ {
			return fmt.Errorf("bridge: add mesh source rewrite: invalid interface name %q", name)
		}
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("bridge: add mesh source rewrite: %w", err)
	}

	chain, rules, err := meshSourceRewriteRules(conn)
	if err != nil {
		return fmt.Errorf("bridge: add mesh source rewrite: %w", err)
	}
	if findMeshSourceRewrite(rules, fromIface) != nil {
		c.logger.Debug("mesh source rewrite already present, idempotent success",
			"component", "bridge",
			"from_iface", fromIface,
			"mesh_iface", meshIface,
		)
		return nil
	}

	if chain == nil {
		table := conn.AddTable(&nftables.Table{
			Family: nftables.TableFamilyIPv4,
			Name:   meshNATTableName,
		})
		chain = conn.AddChain(&nftables.Chain{
			Name:     meshNATChainName,
			Table:    table,
			Type:     nftables.ChainTypeNAT,
			Hooknum:  nftables.ChainHookPostrouting,
			Priority: nftables.ChainPriorityNATSource,
		})
	}

	// nft equivalent: iifname "wg-ua-a0a0a0e1" oifname "plexd0" counter
	// masquerade comment "wg-ua-a0a0a0e1"
	conn.AddRule(&nftables.Rule{
		Table:    chain.Table,
		Chain:    chain,
		Exprs:    meshSourceRewriteExprs(fromIface, meshIface),
		UserData: meshSourceRewriteTag(fromIface),
	})

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("bridge: add mesh source rewrite from %q to %q: %w", fromIface, meshIface, err)
	}

	c.logger.Debug("mesh source rewrite added",
		"component", "bridge",
		"from_iface", fromIface,
		"mesh_iface", meshIface,
	)
	return nil
}

// RemoveMeshSourceRewrite deletes the rule AddMeshSourceRewrite added for
// fromIface. meshIface is not needed to find it and is only logged.
// Idempotent: a missing rule, chain or table returns nil.
func (c *NetlinkRouteController) RemoveMeshSourceRewrite(fromIface, meshIface string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("bridge: remove mesh source rewrite: %w", err)
	}

	_, rules, err := meshSourceRewriteRules(conn)
	if err != nil {
		return fmt.Errorf("bridge: remove mesh source rewrite: %w", err)
	}
	rule := findMeshSourceRewrite(rules, fromIface)
	if rule == nil {
		c.logger.Debug("mesh source rewrite not found, idempotent success",
			"component", "bridge",
			"from_iface", fromIface,
			"mesh_iface", meshIface,
		)
		return nil
	}

	if err := conn.DelRule(rule); err != nil {
		return fmt.Errorf("bridge: remove mesh source rewrite from %q: %w", fromIface, err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("bridge: remove mesh source rewrite from %q: %w", fromIface, err)
	}

	c.logger.Debug("mesh source rewrite removed",
		"component", "bridge",
		"from_iface", fromIface,
		"mesh_iface", meshIface,
	)
	return nil
}

// ResetMeshSourceRewrite deletes the table plexd-mesh-nat with every rewrite
// in it. It touches neither the table plexd-nat nor the policy table plexd.
// Idempotent: a missing table returns nil.
func (c *NetlinkRouteController) ResetMeshSourceRewrite() error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("bridge: reset mesh source rewrite: %w", err)
	}

	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return fmt.Errorf("bridge: reset mesh source rewrite: list tables: %w", err)
	}

	for _, t := range tables {
		if t.Name == meshNATTableName {
			conn.DelTable(t)
			if err := conn.Flush(); err != nil {
				return fmt.Errorf("bridge: reset mesh source rewrite: %w", err)
			}
			c.logger.Debug("mesh source rewrite table removed",
				"component", "bridge",
				"table", meshNATTableName,
			)
			return nil
		}
	}

	// Table does not exist — idempotent success.
	c.logger.Debug("mesh source rewrite table not found, idempotent success",
		"component", "bridge",
		"table", meshNATTableName,
	)
	return nil
}

// meshSourceRewriteRules returns the chain that holds the mesh source
// rewrites and its rules, or a nil chain and no rules when the table or the
// chain does not exist.
func meshSourceRewriteRules(conn *nftables.Conn) (*nftables.Chain, []*nftables.Rule, error) {
	chains, err := conn.ListChainsOfTableFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return nil, nil, fmt.Errorf("list chains: %w", err)
	}
	for _, ch := range chains {
		if ch.Table == nil || ch.Table.Name != meshNATTableName || ch.Name != meshNATChainName {
			continue
		}
		rules, err := conn.GetRules(ch.Table, ch)
		if err != nil {
			return nil, nil, fmt.Errorf("list rules: %w", err)
		}
		return ch, rules, nil
	}
	return nil, nil, nil
}

// findMeshSourceRewrite returns the rule of rules that carries the tag of
// fromIface, or nil when none does.
func findMeshSourceRewrite(rules []*nftables.Rule, fromIface string) *nftables.Rule {
	tag := meshSourceRewriteTag(fromIface)
	for _, r := range rules {
		if bytes.Equal(r.UserData, tag) {
			return r
		}
	}
	return nil
}

// meshSourceRewriteTag returns the user data that tags the rewrite of
// fromIface: a comment TLV in the encoding of libnftnl, so nft list ruleset
// shows it as comment "<fromIface>". The rule is found again by comparing the
// bytes, which needs no parsing of user data another program may have written.
func meshSourceRewriteTag(fromIface string) []byte {
	return userdata.AppendString(nil, userdata.TypeComment, fromIface)
}

// meshSourceRewriteExprs returns the expressions of the rule that masquerades
// packets arriving on fromIface and leaving through meshIface.
// nft equivalent: iifname "<fromIface>" oifname "<meshIface>" counter masquerade
// Each name is compared with its terminating NUL, which is an exact match: the
// kernel loads an interface name padded with zeros to IFNAMSIZ.
func meshSourceRewriteExprs(fromIface, meshIface string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceNameBytes(fromIface)},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceNameBytes(meshIface)},
		&expr.Counter{},
		&expr.Masq{},
	}
}

// ifaceNameBytes returns the interface name as a null-terminated byte slice
// for nftables expression matching. The name is padded to 16 bytes (IFNAMSIZ).
func ifaceNameBytes(name string) []byte {
	buf := make([]byte, 16)
	copy(buf, name)
	// Null terminator is already present since make() zero-initializes.
	return buf[:len(name)+1]
}

