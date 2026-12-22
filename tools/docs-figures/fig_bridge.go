package main

// bridgeFigures are the bridge- figures of bridge mode, the relay, the route controllers, public ingress and the desktop relay.
var bridgeFigures = []func() *Figure{
	bridgeModeDataFlow,
	bridgeNATRelay,
	bridgeNetlinkRouteController,
	bridgeRouteControllersMacOSWindows,
	bridgePublicIngress,
	bridgeACMESNIRouting,
	bridgeDesktopRelay,
}

// brgSub is a bold sub-heading inside a box, in the size of a body line.
func brgSub(s string) Line { return Line{Text: s, Size: sizeBody, Bold: true} }

// bridgeModeDataFlow draws how a bridge forwards traffic from the mesh
// to the access subnets: the host kernel forwards and translates the
// packets, and the Bridge Manager, beside the path, programs forwarding
// and NAT through the RouteController, for
// docs/reference/bridge/bridge-mode.md.
func bridgeModeDataFlow() *Figure {
	f := &Figure{Name: "bridge-mode-data-flow", Title: "Traffic from the mesh through a bridge to the access subnets"}
	const rowY, rowH, lowY = 200.0, 90.0, 410.0
	wg := f.box(roleSubstrate, spec{x: 0, y: rowY, w: 200, h: rowH, lines: []Line{name("WireGuard"), name("interface"), code("plexd0")}})
	peers := f.box(roleAgent, spec{x: 0, y: 0, w: 200, h: 64, lines: []Line{name("Mesh peers")}})
	kernel := f.frame(roleSubstrate, 270, rowY-70, 540, rowH+100, "", "Host kernel", "")
	fwd := f.box(roleSubstrate, spec{x: 300, y: rowY, w: 210, h: rowH, lines: []Line{name("IP forwarding"), code("sysctl")}})
	nat := f.box(roleSubstrate, spec{x: 570, y: rowY, w: 210, h: rowH, lines: []Line{name("NAT"), code("nftables")}})
	acc := f.box(roleSubstrate, spec{x: 880, y: rowY, w: 200, h: rowH, lines: []Line{name("Access-side"), name("interface"), code("eth1")}})
	f.arrow(both, peers.bottom(), wg.top())
	f.arrow(both, wg.right(), fwd.left())
	f.arrow(both, fwd.right(), nat.left())
	f.arrow(both, nat.right(), acc.left())

	// Beside the path: the Bridge Manager programs the kernel and
	// carries no packets.
	rc := f.box(roleAgent, spec{y: lowY, w: 260, h: 64, lines: []Line{codeName("RouteController")}})
	rc.x = kernel.x + kernel.w/2 - rc.w/2
	mgr := f.filled(roleAgent, spec{x: 0, y: lowY, w: 240, h: 64, lines: []Line{name("Bridge Manager")}})
	f.arrow(flow, mgr.right(), rc.left())
	busY := (kernel.y + kernel.h + lowY) / 2
	f.arrow(call, vhv(rc.top(), fwd.bottom(), busY)...)
	f.arrow(call, vhv(rc.top(), nat.bottom(), busY)...)

	ext := f.frame(roleNeutral, acc.x+acc.w-260, lowY, 260, rowH, "", "External network", "")
	f.text(ext.x+16, ext.y+44, "left", body("subnets"))
	f.arrow(both, acc.bottom(), ext.topAt(acc.cx()))
	return f
}

// bridgeNATRelay draws how the relay of a bridge forwards a WireGuard
// datagram between two peers behind NAT, and how the state pull drives
// it, for docs/reference/bridge/nat-relay.md. On Linux 6.6 or newer the
// transport datagrams of a placed session take the kernel path at the
// top instead: the program at tcx ingress forwards them by the session
// table, which the dispatch loop installs and forgets entries in.
func bridgeNATRelay() *Figure {
	f := &Figure{Name: "bridge-nat-relay", Title: "How a bridge relays WireGuard between two peers behind NAT"}
	const kY, rowH = 200.0, 110.0
	peerA := f.box(roleAgent, spec{x: 100, y: 0, w: 240, h: 76, lines: []Line{name("Peer A"), body("behind NAT")}})
	peerB := f.box(roleAgent, spec{x: 820, y: 0, w: 240, h: 76, lines: []Line{name("Peer B"), body("behind NAT")}})
	fr := f.frame(roleSubstrate, 0, 150, 1100, 0, "", "Bridge node", "relay")

	// The kernel path: the program forwards a placed session's
	// transport datagrams from one peer to the other by its table.
	prog := f.box(roleSubstrate, spec{x: 400, y: kY, w: 260, h: rowH, lines: []Line{
		codeName("relay_forward"), body("at tcx ingress"), body("Linux 6.6+"),
	}})
	table := f.store(roleSubstrate, spec{x: 720, y: kY, w: 220, h: rowH, lines: []Line{
		codeName("relay_sessions"), body("placed sessions"),
	}})
	f.arrow(relation, prog.right(), table.left())
	f.arrow(both, peerA.right(), pt{450, peerA.cy()}, prog.topAt(450))
	f.arrow(both, peerB.left(), pt{610, peerB.cy()}, prog.topAt(610))
	f.label(pt{530, peerA.cy()}, body("transport datagrams of placed sessions"))

	busY := kY + rowH + 40
	rowY := busY + 50
	sock := f.box(roleAgent, spec{x: 40, y: rowY, w: 300, h: rowH, lines: []Line{
		name("UDP socket"), body("on the pulled"), code("listen_port"),
	}})
	parse := f.box(roleAgent, spec{x: 410, y: rowY, w: 260, h: rowH, lines: []Line{
		codeName("parseWGMessage"), body("type, sender and"), body("receiver index"),
	}})
	dest := f.box(roleAgent, spec{x: 740, y: rowY, w: 320, h: rowH, lines: []Line{
		brgSub("handshake:"), body("CheckMAC1 per listed peer"), brgSub("every message:"), body("indices table"),
	}})
	f.arrow(flow, sock.right(), parse.left())
	f.arrow(flow, parse.right(), dest.left())
	loopY := rowY + rowH + 50
	f.arrow(flow, dest.bottom(), pt{dest.cx(), loopY}, pt{sock.cx(), loopY}, sock.bottom())
	f.label(pt{parse.cx(), loopY}, body("dispatch loop"))

	// Every other datagram reaches the socket, and the dispatch loop
	// writes a placed session into the kernel's table when it routes the
	// session's first transport datagram itself.
	f.arrow(both, peerA.bottomAt(250), sock.topAt(250))
	f.labelLeft(pt{250, 110}, body("WireGuard datagram"))
	f.arrow(both, peerB.bottomAt(1000), pt{1000, busY}, pt{310, busY}, sock.topAt(310))
	f.label(pt{(1000 + 310) / 2, busY}, body("WireGuard datagram"))
	f.arrow(call, dest.topAt(table.cx()), table.bottom())
	f.labelRight(pt{table.cx(), (busY + rowY) / 2}, body("install, forget"))

	ctlY := loopY + 60
	pull := f.sheet(roleCore, spec{x: 40, y: ctlY, w: 300, h: 80, lines: []Line{name("state pull"), code("bridge.relay, peers")}})
	h := f.box(roleAgent, spec{x: 410, y: ctlY, w: 320, h: 80, lines: []Line{codeName("RelayReconcileHandler")}})
	cfg := f.box(roleAgent, spec{x: 800, y: ctlY, w: 260, h: 80, lines: []Line{codeName("Configure / Stop")}})
	f.arrow(flow, pull.right(), h.left())
	f.arrow(flow, h.right(), cfg.left())
	fr.h = cfg.y + cfg.h + 30 - fr.y
	return f
}

// brgCallerH is the height of a manager box in the two route controller
// figures: its name and two lines of what it asks for, clear of a chip
// on its top edge.
const brgCallerH = 100.0

// bridgeNetlinkRouteController draws the Linux route controller, the
// managers that call it and the three kernel interfaces it programs,
// for docs/reference/bridge/netlink-route-controller.md. plexd up
// builds one controller on every node and hands it to all five: the
// three bridge managers run in bridge mode only, the WireGuard manager
// adds the peer routes on every node, and the Area forwarder raises
// and restores the forwarding switch of the mesh interface on every
// node whose WireGuard interface came up.
func bridgeNetlinkRouteController() *Figure {
	f := &Figure{Name: "bridge-netlink-route-controller", Title: "The Linux route controller and what it programs"}
	const w, gap, mgrW, mgrGap = 300.0, 60.0, 220.0, 20.0
	callers := [][]Line{
		{name("Bridge Manager"), body("access routes,"), body("forwarding, NAT")},
		{codeName("UserAccessManager"), body("forwarding,"), body("source rewrite")},
		{codeName("SiteToSiteManager"), body("routes, forwarding,"), body("source rewrite")},
		{codeName("wireguard.Manager"), body("peer routes,"), body("on every node")},
		{codeName("AreaForwarder"), body("forwarding switch"), body("of a border Node")},
	}
	// The callers are wider than the kernel interfaces, so both rows
	// centre on the callers' row.
	callersW := float64(len(callers))*mgrW + float64(len(callers)-1)*mgrGap
	center := callersW / 2
	subsX := center - (3*w+2*gap)/2
	ctrl := f.filled(roleAgent, spec{x: center - 200, y: brgCallerH + 110, w: 400, h: 64, lines: []Line{codeName("NetlinkRouteController")}})
	callBus := brgCallerH + 55
	for i, lines := range callers {
		m := f.box(roleAgent, spec{x: float64(i) * (mgrW + mgrGap), y: 0, w: mgrW, h: brgCallerH, lines: lines})
		if i < 3 {
			f.chipOn(m, "bridge mode", colorGrey)
		}
		f.arrow(flow, vhv(m.bottom(), ctrl.top(), callBus)...)
	}
	busY := ctrl.y + ctrl.h + 50
	subs := [][]Line{
		{name("netlink"), body("routes")},
		{name("sysctl"), body("forwarding")},
		{name("nftables"), body("NAT, mesh source rewrite")},
	}
	for i, l := range subs {
		n := f.box(roleSubstrate, spec{x: subsX + float64(i)*(w+gap), y: busY + 50, w: w, h: 80, lines: l})
		f.arrow(call, vhv(ctrl.bottom(), n.top(), busY)...)
	}
	return f
}

// bridgeRouteControllersMacOSWindows draws the macOS and Windows route
// controllers, the managers that call them, and what each delegates
// to, for docs/reference/bridge/route-controllers-macos-windows.md.
// The bridge manager runs in bridge mode only; the WireGuard manager
// adds the peer routes on every node. The user access and site-to-site
// managers serve providers and tunnels in bridge mode on both
// platforms: they call the route controller for forwarding and routes,
// and the mesh source rewrite of the platform, PFController on macOS
// and wireguard.MeshRewriter on Windows, which rewrites inside the
// plexd process between its own wireguard-go devices. On Windows the
// site-to-site manager also exempts a tunnel's adapter from the bridge
// NAT through WFPController. Those two managers sit in a row of their
// own below the bus of the other two, so none of their calls crosses
// it.
func bridgeRouteControllersMacOSWindows() *Figure {
	f := &Figure{Name: "bridge-route-controllers-macos-windows", Title: "The macOS and Windows route controllers and what they program"}
	const busY, servedY, servedH = brgCallerH + 50, brgCallerH + 100, 120.0
	const ctrlY = servedY + servedH + 80
	const leafY, leafW, leafH = ctrlY + 160, 180.0, 76.0
	leaf := func(x float64, r role, lines ...Line) *node {
		return f.box(r, spec{x: x, y: leafY, w: leafW, h: leafH, lines: lines})
	}
	route := leaf(0, roleSubstrate, codeName("route(8)"))
	sysctl := leaf(210, roleSubstrate, codeName("sysctl(8)"))
	pf := leaf(420, roleAgent, codeName("PFController"), body("NAT, rewrite"))
	wfp := leaf(810, roleAgent, codeName("WFPController"), body("NAT, exemption"))
	ipcfg := leaf(1020, roleSubstrate, codeName("winipcfg"))

	// The rewriter sits between the two route controllers, with a gap
	// on either side for the managers' calls to PFController and
	// WFPController.
	darwin := f.filled(roleAgent, spec{x: 180, y: ctrlY, w: 300, h: 64, lines: []Line{codeName("DarwinRouteController")}})
	rewriter := f.box(roleAgent, spec{x: 540, y: ctrlY, w: 270, h: 64, lines: []Line{
		codeName("wireguard.MeshRewriter"), body("rewrite on Windows"),
	}})
	windows := f.filled(roleAgent, spec{x: 870, y: ctrlY, w: 300, h: 64, lines: []Line{codeName("WindowsRouteController")}})

	bridgeMgr := f.box(roleAgent, spec{y: 0, w: 300, h: brgCallerH, lines: []Line{
		name("Bridge Manager"), body("access routes,"), body("forwarding, NAT"),
	}})
	bridgeMgr.x = darwin.cx() - bridgeMgr.w/2
	f.chipOn(bridgeMgr, "bridge mode", colorGrey)
	wgMgr := f.box(roleAgent, spec{y: 0, w: 300, h: brgCallerH, lines: []Line{
		codeName("wireguard.Manager"), body("peer routes on every node,"), body("through utunN on macOS"),
	}})
	wgMgr.x = windows.cx() - wgMgr.w/2
	for _, m := range []*node{bridgeMgr, wgMgr} {
		for _, c := range []*node{darwin, windows} {
			f.arrow(flow, vhv(m.bottom(), c.top(), busY)...)
		}
	}

	// The user access and site-to-site managers reach every box they
	// call on a stem of their own: the two route controllers, the
	// rewriter, and PFController and WFPController through the gaps
	// beside the rewriter.
	served := f.box(roleAgent, spec{x: pf.x, y: servedY, w: windows.x + 60 - pf.x, h: servedH, lines: []Line{
		codeName("UserAccessManager"), codeName("SiteToSiteManager"),
		body("forwarding, routes, rewrite,"), body("a tunnel's NAT exemption"),
	}})
	f.chipOn(served, "bridge mode", colorGrey)
	gapL, gapR := (darwin.x+darwin.w+rewriter.x)/2, (rewriter.x+rewriter.w+windows.x)/2
	f.arrow(flow, served.bottomAt(darwin.x+darwin.w-25), darwin.topAt(darwin.x+darwin.w-25))
	f.arrow(flow, served.bottomAt(gapL), pf.topAt(gapL))
	f.arrow(flow, served.bottomAt(rewriter.cx()), rewriter.top())
	f.arrow(flow, served.bottomAt(gapR), wfp.topAt(gapR))
	f.arrow(flow, served.bottomAt(windows.x+30), windows.topAt(windows.x+30))

	// Each arrow leaves its controller on its own stem, so a call and a
	// delegation never share a segment.
	leafBus := darwin.y + darwin.h + 48
	f.arrow(call, vhv(darwin.bottomAt(darwin.x+50), route.top(), leafBus)...)
	f.arrow(call, darwin.bottomAt(sysctl.cx()), sysctl.top())
	f.arrow(flow, vhv(darwin.bottomAt(darwin.x+darwin.w-80), pf.topAt(pf.x+30), leafBus)...)
	f.arrow(flow, windows.bottomAt(wfp.x+wfp.w-40), wfp.topAt(wfp.x+wfp.w-40))
	f.arrow(call, windows.bottomAt(ipcfg.x+ipcfg.w-90), ipcfg.topAt(ipcfg.x+ipcfg.w-90))
	return f
}

// bridgePublicIngress draws how a bridge routes a public TCP
// connection or the datagrams of a UDP client to a target node over
// the mesh, and which handlers feed its listeners and certificates,
// for docs/reference/bridge/public-ingress.md. The plain and the SNI
// port are TCP listeners. The UDP port keeps one flow per client
// address and sends each datagram through the same target dial. A TCP
// and a UDP rule may share a port number, so the bridge runs one
// listener per listen port and protocol. After the bridge ends TLS, a
// host whose rules have no conditions copies bytes to the dial, and a
// host whose rules have conditions reads each request and hands it to
// one rule by path and headers.
func bridgePublicIngress() *Figure {
	f := &Figure{Name: "bridge-public-ingress", Title: "How a bridge routes a public connection to a target node"}
	const lsnX, lsnW, yA, yU, yB, gap = 60.0, 160.0, 210.0, 345.0, 515.0, 64.0
	// modeGap is the room between two boxes of the mode column, and
	// busGap the room between the column and the bus into the dial,
	// wide enough for the label of the terminating host's byte copy.
	const modeW, modeGap, busGap = 240.0, 50.0, 130.0
	clients := f.actor(spec{x: -20, y: 0, w: 360, h: 64, lines: []Line{name("Public internet clients")}})
	fr := f.frame(roleSubstrate, 30, 130, 0, 0, "", "Bridge node", "one listener per listen port and protocol")

	plain := f.box(roleAgent, spec{x: lsnX, y: yA, w: lsnW, h: 70, lines: []Line{codeName(":2222"), body("plain port")}})
	udp := f.box(roleAgent, spec{x: lsnX, y: yU, w: lsnW, h: 70, lines: []Line{codeName(":53"), body("UDP port")}})
	sni := f.box(roleAgent, spec{x: lsnX, y: yB - 35, w: lsnW, h: 70, lines: []Line{codeName(":443"), body("SNI port")}})
	for _, n := range []*node{plain, udp, sni} {
		f.arrow(call, vh(clients.bottomAt(0), n.left())...)
	}
	f.labelRight(pt{0, 97}, body("TCP or UDP to"), code("<bridge>:<listen_port>"))

	peek := f.state(stateNormal, spec{x: lsnX + lsnW + 40, y: yB - 40, w: 266, h: 80, lines: []Line{
		brgSub("peek the ClientHello,"), brgSub("match the server name"),
	}})
	modeX := peek.x + peek.w + gap
	pass := f.state(stateNormal, spec{x: modeX, y: yB - modeGap/2 - 80, w: modeW, h: 80, lines: []Line{
		brgSub("passthrough"), body("replay the peeked bytes"),
	}})
	term := f.state(stateNormal, spec{x: modeX, y: yB + modeGap/2, w: modeW, h: 80, lines: []Line{
		brgSub("terminate, acme"), body("end TLS at the bridge"),
	}})
	// A host whose rules have conditions: the bridge reads each request
	// and hands it to one rule.
	route := f.state(stateNormal, spec{x: modeX, y: term.y + term.h + modeGap, w: modeW, h: 100, lines: []Line{
		brgSub("route each request"), body("by path and headers,"), body("one rule each"),
	}})
	busX := modeX + modeW + busGap
	dial := f.state(stateNormal, spec{x: busX + gap/2, y: yB - 40, w: 150, h: 80, lines: []Line{
		brgSub("dial target"), body("over plexd0"),
	}})
	fr.w = dial.x + dial.w + 32 - fr.x
	f.arrow(flow, sni.right(), peek.left())
	f.arrow(flow, hvh(peek.right(), pass.left(), modeX-gap/2)...)
	f.arrow(flow, hvh(peek.right(), term.left(), modeX-gap/2)...)
	f.arrow(flow, hvh(pass.right(), dial.left(), busX)...)
	f.arrow(flow, hvh(term.right(), dial.left(), busX)...)
	f.label(pt{(term.x + term.w + busX) / 2, term.cy()}, body("copy bytes"))
	f.arrow(flow, term.bottom(), route.top())
	f.labelRight(pt{term.cx(), (term.y + term.h + route.y) / 2}, body("read requests"))
	f.arrow(flow, hvh(route.right(), dial.left(), busX)...)
	// The plain port's edge enters the dial right of the UDP port's, so
	// its descent never crosses the UDP edge below it.
	plainIn, udpIn := dial.topAt(dial.x+dial.w*2/3), dial.topAt(dial.x+dial.w/3)
	f.arrow(flow, hv(plain.right(), plainIn)...)
	f.label(pt{(plain.x + plain.w + plainIn.X) / 2, plain.cy()}, body("forward without reading"))
	f.arrow(flow, hv(udp.right(), udpIn)...)
	f.label(pt{(udp.x + udp.w + udpIn.X) / 2, udp.cy()}, body("one flow per client address"))

	const colX, colW, tgtX, tgtW, rowH = lsnX, 330.0, lsnX + 390, 300.0, 70.0
	rowY := route.y + route.h + 80
	reconcile := f.box(roleAgent, spec{x: colX, y: rowY, w: colW, h: rowH, lines: []Line{codeName("IngressReconcileHandler")}})
	apply := f.box(roleAgent, spec{x: tgtX, y: rowY, w: tgtW, h: rowH, lines: []Line{codeName("IngressManager.Apply")}})
	f.arrow(flow, reconcile.right(), apply.left())
	tableY := rowY - 40
	f.arrow(flow, vhv(apply.top(), sni.bottom(), tableY)...)
	f.label(pt{(sni.cx() + apply.cx()) / 2, tableY}, body("ingressTable per port, swapped in place"))

	secrets := f.box(roleAgent, spec{x: colX, y: rowY + rowH + 30, w: colW, h: rowH, lines: []Line{codeName("IngressSecretInventoryHandler")}})
	termCerts := f.box(roleSecret, spec{x: tgtX, y: secrets.y, w: tgtW, h: rowH, lines: []Line{name("terminate certs")}})
	f.arrow(secretFlow, secrets.right(), termCerts.left())
	acme := f.box(roleAgent, spec{x: colX, y: secrets.y + rowH + 30, w: colW, h: rowH, lines: []Line{codeName("ACMEManager")}})
	acmeCerts := f.box(roleSecret, spec{x: tgtX, y: acme.y, w: tgtW, h: rowH, lines: []Line{name("acme certs"), body("and the challenges on :443")}})
	f.arrow(secretFlow, acme.right(), acmeCerts.left())
	fr.h = acme.y + acme.h + 30 - fr.y

	target := f.box(roleAgent, spec{y: fr.y + fr.h + 70, w: 350, h: 70, lines: []Line{
		name("Target node"), code("targets[i]: address:port"),
	}})
	target.x = fr.x + fr.w - target.w
	f.arrow(call, dial.bottom(), target.topAt(dial.cx()))
	return f
}

// bridgeACMESNIRouting draws how a bridge routes a TLS connection on an
// SNI port in the order of IngressManager.serveConn: the ClientHello
// peek, the server-name match, the ACME challenge the match leaves to
// the bridge, the mode of the matched rule, and the three stages that
// close a connection. It also draws where ACMEManager keeps its
// account, for docs/reference/bridge/acme-sni.md.
func bridgeACMESNIRouting() *Figure {
	f := &Figure{Name: "bridge-acme-sni-routing", Title: "How a bridge routes a TLS connection by its server name"}
	const mainX, mainW, sideX = 60.0, 480.0, 590.0
	clients := f.actor(spec{x: 60, y: 0, w: 340, h: 76, lines: []Line{name("Public internet clients"), body("HTTPS / TLS")}})
	ca := f.box(roleExternal, spec{x: 640, y: 0, w: 260, h: 76, lines: []Line{name("ACME CA"), body("TLS-ALPN-01")}})
	fr := f.frame(roleSubstrate, 30, 150, 1040, 0, "", "Bridge node", "")

	lsn := f.box(roleAgent, spec{x: mainX, y: 230, w: mainW, h: 70, lines: []Line{
		codeName("IngressManager"), body("one listener per SNI port (:443)"),
	}})
	f.arrow(call, clients.bottomAt(230), lsn.topAt(230))
	f.arrow(call, vhv(ca.bottomAt(700), lsn.topAt(430), 113)...)
	f.text(330, 176, "center", body("TLS ClientHello"))

	acme := f.box(roleAgent, spec{x: sideX, y: 220, w: 230, h: 90, lines: []Line{
		codeName("ACMEManager"), body("one autocert.Manager"), body("per account"),
	}})
	f.arrow(call, acme.topAt(800), ca.bottomAt(800))
	f.labelRight(pt{800, 107}, body("HTTPS to the block's"), code("directory_url"))
	cache := f.store(roleStore, spec{x: 870, y: 216, w: 180, h: 98, lines: []Line{name("DirCache"), code("<data_dir>/acme")}})
	f.arrow(secretFlow, acme.right(), pt{cache.x, acme.cy()})

	peek := f.state(stateNormal, spec{x: mainX, y: 370, w: mainW, h: 120, lines: []Line{
		codeName("peekClientHello"), body("crypto/tls parses the hello, at most"), body("16 KiB and 5 s, nothing is answered;"),
		body("it returns the server name and the offered ALPN"),
	}})
	f.arrow(flow, lsn.bottom(), peek.top())

	match := f.state(stateNormal, spec{x: mainX, y: peek.y + peek.h + 60, w: mainW, h: 90, lines: []Line{
		codeName("ingressTable.match(server name)"), body("exact host first, then a wildcard of one label"),
	}})
	f.arrow(flow, peek.bottom(), match.top())

	const outW, outH, outGap = 300.0, 150.0, 40.0
	outY := match.y + match.h + 90
	busY := match.y + match.h + 45
	challenge := f.state(stateNormal, spec{x: mainX, y: outY, w: outW, h: outH, lines: []Line{
		brgSub("TLS-ALPN-01 challenge"), body("on :443 with exactly the ALPN"), body("acme-tls/1, for a host of the"),
		body("account that no rule or an"), body("acme rule matched:"), body("answer it, then close"),
	}})
	pass := f.state(stateNormal, spec{x: mainX + outW + outGap, y: outY, w: outW, h: outH, lines: []Line{
		brgSub("passthrough rule"), body("dial the target, replay"), body("the peeked bytes,"), body("copy both ways"),
	}})
	term := f.state(stateNormal, spec{x: mainX + 2*(outW+outGap), y: outY, w: outW, h: outH, lines: []Line{
		brgSub("terminate or acme rule"), body("TLS handshake at the bridge,"), body("then copy the plaintext to the"),
		body("target, or route each request"), body("of a host with conditions"),
	}})
	for _, n := range []*node{challenge, pass, term} {
		f.arrow(flow, vhv(match.bottom(), n.top(), busY)...)
	}

	// Each stage that closes a connection has its own red arrow into
	// the close state, which spans from beside peek to beside match.
	closed := f.state(stateFailed, spec{x: 710, y: peek.y + 30, w: 340, h: match.y + match.h - 15 - (peek.y + 30), lines: []Line{
		brgSub("no ClientHello, no server name,"), brgSub("no rule, a rule with a reason,"), brgSub("no certificate,"),
		brgSub("or a failed TLS handshake"), body("close the connection"),
	}})
	f.arrow(refuse, peek.right(), pt{closed.x, peek.cy()})
	f.arrow(refuse, match.right(), pt{closed.x, match.cy()})
	// The stem from term lies right of the bus, which ends at term.cx(),
	// so its red crosses no grey line.
	stemX := term.x + term.w - 40
	f.arrow(refuse, term.topAt(stemX), closed.bottomAt(stemX))
	fr.h = outY + outH + 30 - fr.y
	return f
}

// bridgeDesktopRelay draws how the desktop relay of a bridge carries a
// desktop stream between a viewer and a Node, for
// docs/reference/bridge/desktop-relay.md. The viewer's leg is TURN over
// the UDP socket on the wildcard address or over the TLS claim
// IngressManager holds on its port; one turn.Server per transport
// checks the credential with the relay key, the quota and each
// permission. The Node's leg is plain UDP from the relayed socket on the
// bridge's mesh address through plexd0 to the Node's mesh socket, with a
// pinhole at both ends; DTLS and SRTP run end to end through both legs.
// The state pull hands the relay its peers and the TLS host, and
// ACMEManager the certificate IngressManager serves.
func bridgeDesktopRelay() *Figure {
	f := &Figure{Name: "bridge-desktop-relay", Title: "How a bridge relays a desktop stream between a viewer and a Node"}
	const rowH, sideX, sideW = 100.0, 740.0, 330.0
	viewer := f.actor(spec{x: 100, y: 0, w: 420, h: 76, lines: []Line{name("Viewer"), body("browser")}})
	fr := f.frame(roleSubstrate, 0, 150, 0, 0, "", "Bridge node", "")

	// The public side: both transports reach a turn.Server of their own.
	udp := f.box(roleAgent, spec{x: 40, y: 230, w: 260, h: rowH, lines: []Line{
		name("UDP socket"), code(":3478"), body("wildcard address"),
	}})
	ing := f.box(roleAgent, spec{x: 360, y: 230, w: 260, h: rowH, lines: []Line{
		codeName("IngressManager"), body("TLS claim on :443"), code("relayHost first"),
	}})
	f.arrow(both, viewer.bottomAt(200), udp.topAt(200))
	f.labelRight(pt{200, 113}, body("TURN over UDP"))
	f.arrow(both, viewer.bottomAt(ing.cx()), ing.top())
	f.labelRight(pt{ing.cx(), 113}, body("TURN over TLS"))
	acme := f.box(roleAgent, spec{x: sideX, y: 230, w: sideW, h: rowH, lines: []Line{
		codeName("ACMEManager"), body("TLS-ALPN-01 on :443"),
	}})
	f.arrow(secretFlow, acme.left(), ing.right())
	f.label(pt{(ing.x + ing.w + acme.x) / 2, ing.cy()}, body("certificate"))

	turn := f.filled(roleAgent, spec{x: 120, y: 410, w: 480, h: rowH, lines: []Line{
		codeName("turn.Server"), body("one per transport"), body("credential, quota, permission"),
	}})
	f.arrow(both, udp.bottomAt(200), turn.topAt(200))
	f.arrow(both, ing.bottom(), turn.topAt(ing.cx()))
	key := f.store(roleSecret, spec{x: sideX, y: 410, w: sideW, h: rowH, lines: []Line{
		name("relay key"), body("HKDF from the NSK"),
	}})
	f.arrow(secretFlow, key.left(), turn.right())

	// The mesh side: one relayed socket per allocation, and a pinhole
	// for it on the bridge.
	relayed := f.box(roleAgent, spec{x: 40, y: 590, w: 300, h: rowH, lines: []Line{
		name("relayed socket"), body("one per allocation,"), body("on the mesh address"),
	}})
	f.arrow(both, turn.bottomAt(relayed.cx()), relayed.top())
	f.labelRight(pt{relayed.cx(), (turn.y + turn.h + relayed.y) / 2}, code("AllocatePacketConn"))
	enf := f.box(roleAgent, spec{x: sideX, y: 590, w: sideW, h: rowH, lines: []Line{
		codeName("Enforcer"), body("pinhole per allocation"),
	}})
	f.arrow(call, relayed.right(), enf.left())
	f.label(pt{(relayed.x + relayed.w + enf.x) / 2, relayed.cy()}, code("OpenPinhole"))
	wg := f.box(roleSubstrate, spec{x: 40, y: 770, w: 300, h: 80, lines: []Line{
		name("WireGuard interface"), code("plexd0"),
	}})
	f.arrow(both, relayed.bottom(), wg.top())

	// The state pull drives the relay: its peers and the TLS host.
	pull := f.sheet(roleCore, spec{x: 400, y: 770, w: 290, h: 80, lines: []Line{
		name("state pull"), code("bridge.desktop_relay, peers"),
	}})
	h := f.box(roleAgent, spec{x: sideX, y: 770, w: sideW, h: 80, lines: []Line{codeName("DesktopRelayReconcileHandler")}})
	apply := f.box(roleAgent, spec{x: sideX, y: 910, w: sideW, h: 80, lines: []Line{
		codeName("DesktopRelay.Apply"), body("peers and the TLS host"),
	}})
	f.arrow(flow, pull.right(), h.left())
	f.arrow(flow, h.bottom(), apply.top())
	fr.w = sideX + sideW + 40 - fr.x
	fr.h = apply.y + apply.h + 30 - fr.y

	target := f.box(roleAgent, spec{x: 40, y: fr.y + fr.h + 100, w: 300, h: 80, lines: []Line{
		name("Target Node"), body("mesh socket, pinhole"),
	}})
	f.arrow(both, wg.bottom(), target.top())
	f.labelRight(pt{wg.cx(), (fr.y + fr.h + target.y) / 2}, body("UDP, mesh address to mesh address"), body("DTLS and SRTP end to end"))
	return f
}
