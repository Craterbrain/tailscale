// Copyright (c) PlaitOS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/genetlink"
	mnl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Routing, next to Android's netd (whose rules start at 10000) and tailscaled (5270, table 52):
//
//	5290       fwmark 0x20000/0xff0000 goto 5450  WireGuard's own encrypted packets skip our rules
//	5295       oif <full tunnel's interface> lookup <its table>
//	                                              sockets bound to the full tunnel (its DNS servers,
//	                                              asked by the resolver) whatever their mark
//	5300-5428  to <AllowedIP> lookup <table>      one rule per routed AllowedIP; longer prefixes first
//	                                              (priority 5300 + missing bits), so overlapping
//	                                              tunnels resolve by specificity, not by name
//	           a full tunnel's default route is the least specific of these (5332 IPv4, 5428 IPv6):
//	           not fwmark 0x20000/0x20000 lookup <table>, so sockets netd marks "protected from VPN"
//	           (the network stack's validation and captive portal checks, as with an Android VPN)
//	           keep using the real network
//	5450       nop                                the goto target; then netd's rules as usual
//
// A full tunnel's table holds its default route and "throw" routes for the local networks
// (every subnet the phone is on, link-local, multicast, broadcast): those lookups fall through to
// netd's rules, so the LAN (printers, casting, mDNS discovery) stays reachable on Wi-Fi. The
// throws follow the phone's addresses (checked every two seconds). Only one tunnel at a time can
// carry the default route.
//
// Each tunnel keeps its table (5401-5499) while it is up. Changes are applied as a difference:
// rules and routes of tunnels that did not change are never removed, not even briefly.
//
// Our sockets and WireGuard's carry only netd's "protected from VPN" mark bit with network 0, so
// netd sends them on the default network and never into a VPN app.
const (
	bypassMark   = 0x20000
	markMask     = 0xff0000
	prefBypass   = 5290
	prefOif      = 5295
	prefTunnel   = 5300
	prefEnd      = 5450
	tableBase    = 5401
	tableLast    = 5499
	ifnamePrefix = "wgp"
)

type wgState struct {
	up        map[string]*wgConfig          // name → what is configured now
	tables    map[string]int                // name → its routing table, kept while it is up
	handshake map[string]map[[32]byte]int64 // name → peer → newest handshake (unix ms), from refreshCounters
	full      string                        // the tunnel carrying the default route, "" = none
	lanSig    string                        // the local networks the full tunnel's throws were made for
}

func newWGState() *wgState {
	return &wgState{up: map[string]*wgConfig{}, tables: map[string]int{}, handshake: map[string]map[[32]byte]int64{}}
}

// apply makes the kernel match tunnels: interfaces created, updated or removed, then the rules
// and routes brought to what the tunnels that are up need.
func (s *wgState) apply(tunnels []*wgConfig) map[string]error {
	results := map[string]error{}
	wanted := map[string]*wgConfig{}
	for _, c := range tunnels {
		wanted[c.ifname] = c
	}
	// Remove our interfaces that are no longer wanted (also after a crash: any wgp* link)
	links, _ := netlink.LinkList()
	for _, l := range links {
		name := l.Attrs().Name
		if strings.HasPrefix(name, ifnamePrefix) && l.Type() == "wireguard" && wanted[name] == nil {
			netlink.LinkDel(l)
		}
	}
	for name, c := range s.up {
		if _, ok := wanted[c.ifname]; !ok {
			delete(s.up, name)
		}
	}
	for _, c := range tunnels {
		if old := s.up[c.name]; old != nil && old.text == c.text {
			continue // unchanged: leave it running
		}
		if err := bringUp(c); err != nil {
			if l, lerr := netlink.LinkByName(c.ifname); lerr == nil {
				netlink.LinkDel(l)
			}
			delete(s.up, c.name)
			results[c.name] = err
			continue
		}
		s.up[c.name] = c
	}
	s.syncRouting(results)
	return results
}

func bringUp(c *wgConfig) error {
	if l, err := netlink.LinkByName(c.ifname); err == nil {
		netlink.LinkDel(l)
	}
	la := netlink.NewLinkAttrs()
	la.Name = c.ifname
	la.MTU = c.mtu
	link := &netlink.Wireguard{LinkAttrs: la}
	if err := netlink.LinkAdd(link); err != nil {
		return fmt.Errorf("creating the interface: %w", err)
	}
	l, err := netlink.LinkByName(c.ifname)
	if err != nil {
		return err
	}
	if err := configureDevice(c); err != nil {
		return err
	}
	for _, a := range c.addresses {
		addr := &netlink.Addr{IPNet: prefixNet(a)}
		if err := netlink.AddrAdd(l, addr); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("address %s: %w", a, err)
		}
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return fmt.Errorf("bringing it up: %w", err)
	}
	return nil
}

func prefixNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

type ruleKey struct {
	family, priority, table, gotoTarget, typ int
	mark                                     uint32
	dst, oif                                 string
	invert                                   bool
}

// keyOf identifies a rule the same way whether we built it or the kernel listed it (the kernel
// fills in the action type and reports "no goto" and "no table" its own way).
func keyOf(r netlink.Rule) ruleKey {
	k := ruleKey{family: r.Family, priority: r.Priority, table: r.Table, gotoTarget: r.Goto, typ: int(r.Type), mark: r.Mark,
		oif: r.OifName, invert: r.Invert}
	if r.Dst != nil {
		k.dst = r.Dst.String()
	}
	if k.gotoTarget < 0 {
		k.gotoTarget = 0
	}
	switch {
	case k.priority == prefEnd: // our nop goto target (the netlink library does not report the type back)
		k.typ = unix.FR_ACT_NOP
	case k.gotoTarget > 0:
		k.typ = unix.FR_ACT_GOTO
	case k.typ == 0:
		k.typ = unix.FR_ACT_TO_TBL
	}
	if k.typ != unix.FR_ACT_TO_TBL {
		k.table = 0
	}
	return k
}

type routeKey struct {
	table, oif int
	dst        string
}

// dstKey: a route's destination as a key; the kernel may list a default route without one.
func dstKey(rt netlink.Route, fam int) string {
	if rt.Dst != nil {
		return rt.Dst.String()
	}
	if fam == netlink.FAMILY_V6 {
		return "::/0"
	}
	return "0.0.0.0/0"
}

// Always local, whatever network the phone is on: link-local, multicast, broadcast.
var alwaysLocal = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// localNetworks: the subnets of the phone's own interfaces (Wi-Fi, mobile data, Ethernet, a VPN
// app's), not counting loopback, our tunnels, tailscale0 and Android's dummy interface.
func localNetworks() []netip.Prefix {
	names := map[int]string{}
	links, _ := netlink.LinkList()
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	addrs, _ := netlink.AddrList(nil, netlink.FAMILY_ALL)
	for _, a := range addrs {
		n := names[a.LinkIndex]
		if n == "" || n == "lo" || strings.HasPrefix(n, ifnamePrefix) || strings.HasPrefix(n, "tailscale") ||
			strings.HasPrefix(n, "dummy") || a.Scope == unix.RT_SCOPE_HOST || a.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ones, _ := a.Mask.Size()
		if ones == 0 {
			continue
		}
		p := netip.PrefixFrom(ip.Unmap(), ones).Masked()
		if p.Addr().IsLinkLocalUnicast() || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func lanSignature(ps []netip.Prefix) string {
	var sb strings.Builder
	for _, p := range ps {
		sb.WriteString(p.String())
		sb.WriteByte(' ')
	}
	return sb.String()
}

// lanChanged: the phone's local networks are not what the full tunnel's throws were made for
// (it joined another Wi-Fi, mobile data got a new address).
func (s *wgState) lanChanged() bool {
	return s.full != "" && lanSignature(localNetworks()) != s.lanSig
}

// syncRouting brings our rules and routes to what the tunnels in s.up need: missing ones are
// added first, then stale ones removed, so nothing that stays is ever briefly missing. A tunnel
// whose route or rule cannot be added is reported (results) and its DNS routes are left out.
func (s *wgState) syncRouting(results map[string]error) {
	// Tables: keep each tunnel's, give new tunnels the lowest free one
	for name := range s.tables {
		if s.up[name] == nil {
			delete(s.tables, name)
		}
	}
	used := map[int]bool{}
	for _, t := range s.tables {
		used[t] = true
	}
	names := make([]string, 0, len(s.up))
	for name := range s.up {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := s.tables[name]; ok {
			continue
		}
		for t := tableBase; t <= tableLast; t++ {
			if !used[t] {
				s.tables[name], used[t] = t, true
				break
			}
		}
	}

	// The full tunnel: the first by name; another one that also wants the default route keeps
	// its split routes and reports why it does not carry everything
	s.full = ""
	for _, name := range names {
		if !s.up[name].full() {
			continue
		}
		if s.full == "" {
			s.full = name
		} else if results[name] == nil {
			results[name] = fmt.Errorf("only one tunnel can carry all traffic; %s already does", s.full)
		}
	}

	wantRules := map[ruleKey]netlink.Rule{}
	wantRoutes := map[routeKey]netlink.Route{}
	routeOwner := map[routeKey]string{}
	ruleOwner := map[ruleKey]string{}
	if len(s.up) > 0 {
		for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			end := *netlink.NewRule()
			end.Family, end.Priority, end.Type, end.Table = fam, prefEnd, unix.FR_ACT_NOP, 0
			wantRules[keyOf(end)] = end
			bypass := *netlink.NewRule()
			bypass.Family, bypass.Priority, bypass.Table = fam, prefBypass, 0
			bypass.Mark, bypass.Mask, bypass.Goto = bypassMark, ptr(uint32(markMask)), prefEnd
			wantRules[keyOf(bypass)] = bypass
		}
	}
	for _, name := range names {
		c, table := s.up[name], s.tables[name]
		if table == 0 {
			results[name] = fmt.Errorf("no free routing table")
			continue
		}
		l, err := netlink.LinkByName(c.ifname)
		if err != nil {
			results[name] = err
			continue
		}
		for _, p := range c.routes {
			fam, bits := netlink.FAMILY_V4, 32
			if p.Addr().Is6() {
				fam, bits = netlink.FAMILY_V6, 128
			}
			rt := netlink.Route{LinkIndex: l.Attrs().Index, Dst: prefixNet(p), Table: table, Scope: netlink.SCOPE_LINK}
			rk := routeKey{table: table, oif: rt.LinkIndex, dst: rt.Dst.String()}
			wantRoutes[rk], routeOwner[rk] = rt, name
			rule := *netlink.NewRule()
			rule.Family, rule.Priority, rule.Table = fam, prefTunnel+(bits-p.Bits()), table
			rule.Dst = prefixNet(p)
			k := keyOf(rule)
			wantRules[k], ruleOwner[k] = rule, name
		}
		if name != s.full {
			continue
		}
		lan := localNetworks()
		s.lanSig = lanSignature(lan)
		for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			v6 := fam == netlink.FAMILY_V6
			if (v6 && !c.fullV6) || (!v6 && !c.fullV4) {
				continue
			}
			def, bits := netip.MustParsePrefix("0.0.0.0/0"), 32
			if v6 {
				def, bits = netip.MustParsePrefix("::/0"), 128
			}
			rt := netlink.Route{LinkIndex: l.Attrs().Index, Dst: prefixNet(def), Table: table, Scope: netlink.SCOPE_LINK}
			rk := routeKey{table: table, oif: rt.LinkIndex, dst: def.String()}
			wantRoutes[rk], routeOwner[rk] = rt, name
			for _, p := range append(append([]netip.Prefix{}, alwaysLocal...), lan...) {
				if p.Addr().Is6() != v6 {
					continue
				}
				th := netlink.Route{Dst: prefixNet(p), Table: table, Type: unix.RTN_THROW}
				tk := routeKey{table: table, dst: th.Dst.String()}
				wantRoutes[tk], routeOwner[tk] = th, name
			}
			all := *netlink.NewRule()
			all.Family, all.Priority, all.Table = fam, prefTunnel+bits, table
			all.Mark, all.Mask, all.Invert = bypassMark, ptr(uint32(bypassMark)), true
			k := keyOf(all)
			wantRules[k], ruleOwner[k] = all, name
			bound := *netlink.NewRule()
			bound.Family, bound.Priority, bound.Table, bound.OifName = fam, prefOif, table, c.ifname
			k = keyOf(bound)
			wantRules[k], ruleOwner[k] = bound, name
		}
	}
	if s.full == "" {
		s.lanSig = ""
	}

	// Routes first (a rule pointing at an empty table would send traffic nowhere), then rules
	for k, rt := range wantRoutes {
		r := rt
		if err := netlink.RouteReplace(&r); err != nil && results[routeOwner[k]] == nil {
			results[routeOwner[k]] = fmt.Errorf("route %s: %w", k.dst, err)
		}
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		have := map[ruleKey]bool{}
		rules, err := netlink.RuleList(fam)
		if err == nil {
			for _, r := range rules {
				if r.Priority < prefBypass || r.Priority > prefEnd {
					continue
				}
				k := keyOf(r)
				if _, ok := wantRules[k]; ok {
					have[k] = true
				}
			}
		}
		for k, r := range wantRules {
			if k.family != fam || have[k] {
				continue
			}
			rr := r
			if err := netlink.RuleAdd(&rr); err != nil && !errors.Is(err, unix.EEXIST) {
				if owner := ruleOwner[k]; owner != "" {
					if results[owner] == nil {
						results[owner] = fmt.Errorf("rule %s: %w", k.dst, err)
					}
				} else {
					// the shared bypass or end rule: without it WireGuard's own packets could loop, so
					// no tunnel counts as up
					for _, name := range names {
						if results[name] == nil {
							results[name] = fmt.Errorf("routing rule %d: %w", k.priority, err)
						}
					}
				}
			}
		}
		for _, r := range rules {
			if r.Priority < prefBypass || r.Priority > prefEnd {
				continue
			}
			if _, ok := wantRules[keyOf(r)]; !ok {
				rr := r
				netlink.RuleDel(&rr)
			}
		}
		// Stale routes in our tables (a tunnel's old routes, or a table no tunnel has now)
		for t := tableBase; t <= tableLast; t++ {
			routes, _ := netlink.RouteListFiltered(fam, &netlink.Route{Table: t}, netlink.RT_FILTER_TABLE)
			for _, rt := range routes {
				oif := rt.LinkIndex
				if rt.Type == unix.RTN_THROW {
					oif = 0 // the kernel lists IPv6 throw routes on lo
				}
				if _, ok := wantRoutes[routeKey{table: t, oif: oif, dst: dstKey(rt, fam)}]; !ok {
					r := rt
					netlink.RouteDel(&r)
				}
			}
		}
	}
}

// stalePeer is one peer whose endpoint is a host name and that has had no handshake for a while.
type stalePeer struct {
	tunnel   string
	ifname   string
	key      [32]byte
	endpoint string
}

// staleEndpoints: peers, each judged by its own handshake, whose endpoint is a host name that may
// point somewhere else now (a server that moved, a different answer on this network).
func (s *wgState) staleEndpoints(age time.Duration) []stalePeer {
	var out []stalePeer
	for name, c := range s.up {
		for _, p := range c.peers {
			host, _, err := net.SplitHostPort(p.endpoint)
			if err != nil {
				continue
			}
			if _, err := netip.ParseAddr(host); err == nil {
				continue // a literal address: nothing to look up
			}
			hs := s.handshake[name][p.publicKey]
			if hs == 0 || time.Since(time.UnixMilli(hs)) > age {
				out = append(out, stalePeer{tunnel: name, ifname: c.ifname, key: p.publicKey, endpoint: p.endpoint})
			}
		}
	}
	return out
}

// refresh looks the peer's endpoint up again and updates only that peer's endpoint: the
// interface, the routes and every other peer (and its session) stay as they are.
func (p stalePeer) refresh() {
	sa, err := resolveEndpoint(p.endpoint)
	if err != nil {
		log.Printf("%s: %v", p.tunnel, err)
		return
	}
	conn, fam, err := wgConn()
	if err != nil {
		return
	}
	defer conn.Close()
	ae := mnl.NewAttributeEncoder()
	ae.String(unix.WGDEVICE_A_IFNAME, p.ifname)
	ae.Nested(unix.WGDEVICE_A_PEERS, func(pe *mnl.AttributeEncoder) error {
		pe.Nested(0, func(e *mnl.AttributeEncoder) error {
			e.Bytes(unix.WGPEER_A_PUBLIC_KEY, p.key[:])
			e.Uint32(unix.WGPEER_A_FLAGS, unix.WGPEER_F_UPDATE_ONLY)
			e.Bytes(unix.WGPEER_A_ENDPOINT, sa)
			return nil
		})
		return nil
	})
	data, err := ae.Encode()
	if err != nil {
		return
	}
	if _, err := conn.Execute(genetlink.Message{
		Header: genetlink.Header{Command: unix.WG_CMD_SET_DEVICE, Version: fam.Version},
		Data:   data,
	}, fam.ID, mnl.Request|mnl.Acknowledge); err != nil {
		log.Printf("%s: updating an endpoint: %v", p.tunnel, err)
	}
}

func ptr[T any](v T) *T { return &v }

// ------------------------------------------------------------------ WireGuard generic netlink

func wgConn() (*genetlink.Conn, genetlink.Family, error) {
	c, err := genetlink.Dial(nil)
	if err != nil {
		return nil, genetlink.Family{}, err
	}
	f, err := c.GetFamily(unix.WG_GENL_NAME)
	if err != nil {
		c.Close()
		return nil, genetlink.Family{}, fmt.Errorf("the kernel has no WireGuard: %w", err)
	}
	return c, f, nil
}

func configureDevice(c *wgConfig) error {
	conn, fam, err := wgConn()
	if err != nil {
		return err
	}
	defer conn.Close()
	ae := mnl.NewAttributeEncoder()
	ae.String(unix.WGDEVICE_A_IFNAME, c.ifname)
	ae.Bytes(unix.WGDEVICE_A_PRIVATE_KEY, c.privateKey[:])
	ae.Uint32(unix.WGDEVICE_A_FLAGS, unix.WGDEVICE_F_REPLACE_PEERS)
	ae.Uint16(unix.WGDEVICE_A_LISTEN_PORT, uint16(c.listenPort))
	ae.Uint32(unix.WGDEVICE_A_FWMARK, bypassMark)
	var resolveErr error
	ae.Nested(unix.WGDEVICE_A_PEERS, func(pe *mnl.AttributeEncoder) error {
		for i, p := range c.peers {
			pe.Nested(uint16(i), func(e *mnl.AttributeEncoder) error {
				e.Bytes(unix.WGPEER_A_PUBLIC_KEY, p.publicKey[:])
				if p.psk != nil {
					e.Bytes(unix.WGPEER_A_PRESHARED_KEY, p.psk[:])
				}
				e.Uint32(unix.WGPEER_A_FLAGS, unix.WGPEER_F_REPLACE_ALLOWEDIPS)
				if p.endpoint != "" {
					sa, err := resolveEndpoint(p.endpoint)
					if err != nil {
						resolveErr = err
					} else {
						e.Bytes(unix.WGPEER_A_ENDPOINT, sa)
					}
				}
				e.Uint16(unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, uint16(p.keepalive))
				e.Nested(unix.WGPEER_A_ALLOWEDIPS, func(ae *mnl.AttributeEncoder) error {
					for j, a := range p.allowed {
						ae.Nested(uint16(j), func(x *mnl.AttributeEncoder) error {
							fam := uint16(unix.AF_INET)
							if a.Addr().Is6() {
								fam = unix.AF_INET6
							}
							x.Uint16(unix.WGALLOWEDIP_A_FAMILY, fam)
							x.Bytes(unix.WGALLOWEDIP_A_IPADDR, a.Addr().AsSlice())
							x.Uint8(unix.WGALLOWEDIP_A_CIDR_MASK, uint8(a.Bits()))
							return nil
						})
					}
					return nil
				})
				return nil
			})
		}
		return nil
	})
	if resolveErr != nil {
		return resolveErr
	}
	data, err := ae.Encode()
	if err != nil {
		return err
	}
	_, err = conn.Execute(genetlink.Message{
		Header: genetlink.Header{Command: unix.WG_CMD_SET_DEVICE, Version: fam.Version},
		Data:   data,
	}, fam.ID, mnl.Request|mnl.Acknowledge)
	if err != nil {
		return fmt.Errorf("configuring WireGuard: %w", err)
	}
	return nil
}

// resolveEndpoint turns host:port into a sockaddr_in/in6, as the kernel wants it. Names go
// through Android's resolver (feature/androiddns), so Private DNS applies.
func resolveEndpoint(ep string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(ep)
	if err != nil {
		return nil, fmt.Errorf("endpoint %q: %v", ep, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("endpoint %q: bad port", ep)
	}
	addr, err := netip.ParseAddr(host)
	zone := ""
	if err == nil {
		zone = addr.Zone()
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ips, lerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if lerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("could not look up %s (no network yet?)", host)
		}
		addr = ips[0]
		for _, ip := range ips { // prefer IPv4: more networks route it
			if ip.Is4() || ip.Is4In6() {
				addr = ip
				break
			}
		}
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := make([]byte, 16)
		binary.NativeEndian.PutUint16(b[0:], unix.AF_INET)
		binary.BigEndian.PutUint16(b[2:], uint16(port))
		a := addr.As4()
		copy(b[4:], a[:])
		return b, nil
	}
	b := make([]byte, 28)
	binary.NativeEndian.PutUint16(b[0:], unix.AF_INET6)
	binary.BigEndian.PutUint16(b[2:], uint16(port))
	a := addr.WithZone("").As16()
	copy(b[8:], a[:])
	if zone != "" { // a link-local endpoint needs its interface
		ifc, err := net.InterfaceByName(zone)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: no interface %s", ep, zone)
		}
		binary.NativeEndian.PutUint32(b[24:], uint32(ifc.Index))
	}
	return b, nil
}

// refreshCounters fills in rx/tx and the newest handshake of every tunnel that is up.
func (s *wgState) refreshCounters(st map[string]*tunnelStatus) {
	if len(s.up) == 0 {
		return
	}
	conn, fam, err := wgConn()
	if err != nil {
		return
	}
	defer conn.Close()
	for name, c := range s.up {
		ts := st[name]
		if ts == nil {
			continue
		}
		ae := mnl.NewAttributeEncoder()
		ae.String(unix.WGDEVICE_A_IFNAME, c.ifname)
		data, _ := ae.Encode()
		msgs, err := conn.Execute(genetlink.Message{
			Header: genetlink.Header{Command: unix.WG_CMD_GET_DEVICE, Version: fam.Version},
			Data:   data,
		}, fam.ID, mnl.Request|mnl.Dump)
		if err != nil {
			continue
		}
		var rx, tx, hs int64
		shakes := map[[32]byte]int64{}
		for _, m := range msgs {
			ad, err := mnl.NewAttributeDecoder(m.Data)
			if err != nil {
				continue
			}
			for ad.Next() {
				if ad.Type() != unix.WGDEVICE_A_PEERS {
					continue
				}
				ad.Nested(func(peers *mnl.AttributeDecoder) error {
					for peers.Next() {
						peers.Nested(func(p *mnl.AttributeDecoder) error {
							var key [32]byte
							var peerHs int64
							defer func() { shakes[key] = peerHs }()
							for p.Next() {
								switch p.Type() {
								case unix.WGPEER_A_PUBLIC_KEY:
									copy(key[:], p.Bytes())
								case unix.WGPEER_A_RX_BYTES:
									rx += int64(p.Uint64())
								case unix.WGPEER_A_TX_BYTES:
									tx += int64(p.Uint64())
								case unix.WGPEER_A_LAST_HANDSHAKE_TIME:
									b := p.Bytes()
									if len(b) >= 16 {
										sec := int64(binary.NativeEndian.Uint64(b[0:]))
										nsec := int64(binary.NativeEndian.Uint64(b[8:]))
										ms := sec*1000 + nsec/1e6
										peerHs = ms
										if ms > hs {
											hs = ms
										}
									}
								}
							}
							return nil
						})
					}
					return nil
				})
			}
		}
		ts.Rx, ts.Tx, ts.Handshake = rx, tx, hs
		s.handshake[name] = shakes
	}
}
