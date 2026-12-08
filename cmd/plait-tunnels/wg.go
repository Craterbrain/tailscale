// Copyright (c) PlaitOS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
//	5290  fwmark 0x20000/0xff0000 goto 5400   WireGuard's own encrypted packets skip our rules
//	5300  to <AllowedIP> lookup 5401+n        one rule per routed AllowedIP of tunnel n
//	5400  nop                                 the goto target; then netd's rules as usual
//
// Our sockets and WireGuard's carry only netd's "protected from VPN" mark bit with network 0, so
// netd sends them on the default network and never into a VPN app.
const (
	bypassMark   = 0x20000
	markMask     = 0xff0000
	prefBypass   = 5290
	prefTunnel   = 5300
	prefEnd      = 5400
	tableBase    = 5401
	ifnamePrefix = "wgp"
)

type wgState struct {
	up map[string]*wgConfig // name → what is configured now
}

func newWGState() *wgState { return &wgState{up: map[string]*wgConfig{}} }

// apply makes the kernel match tunnels: interfaces created, updated or removed, then every rule
// and route of ours rebuilt (a few microseconds; connections are unaffected).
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
	if err := s.rebuildRouting(tunnels, results); err != nil {
		for _, c := range tunnels {
			if results[c.name] == nil {
				results[c.name] = fmt.Errorf("routing: %w", err)
			}
		}
	}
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

// rebuildRouting deletes every rule and route of ours and adds them for the tunnels that are up.
func (s *wgState) rebuildRouting(tunnels []*wgConfig, results map[string]error) error {
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleList(fam)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if r.Priority >= prefBypass && r.Priority <= prefEnd {
				rr := r
				netlink.RuleDel(&rr)
			}
		}
		for t := tableBase; t < tableBase+100; t++ {
			routes, _ := netlink.RouteListFiltered(fam, &netlink.Route{Table: t}, netlink.RT_FILTER_TABLE)
			for _, rt := range routes {
				r := rt
				netlink.RouteDel(&r)
			}
		}
	}
	active := 0
	for _, c := range tunnels {
		if results[c.name] == nil && s.up[c.name] != nil {
			active++
		}
	}
	if active == 0 {
		return nil
	}
	var errAcc error
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		end := netlink.NewRule()
		end.Family, end.Priority, end.Type = fam, prefEnd, unix.FR_ACT_NOP
		end.Table = 0
		if err := netlink.RuleAdd(end); err != nil && !errors.Is(err, unix.EEXIST) {
			errAcc = err
		}
		bypass := netlink.NewRule()
		bypass.Family, bypass.Priority = fam, prefBypass
		bypass.Mark, bypass.Mask = bypassMark, ptr(uint32(markMask))
		bypass.Goto = prefEnd
		bypass.Table = 0
		if err := netlink.RuleAdd(bypass); err != nil && !errors.Is(err, unix.EEXIST) {
			errAcc = err
		}
	}
	n := 0
	for _, c := range tunnels {
		if results[c.name] != nil || s.up[c.name] == nil {
			continue
		}
		table := tableBase + n
		n++
		l, err := netlink.LinkByName(c.ifname)
		if err != nil {
			results[c.name] = err
			continue
		}
		for _, p := range c.routes {
			fam := netlink.FAMILY_V4
			if p.Addr().Is6() {
				fam = netlink.FAMILY_V6
			}
			rt := &netlink.Route{LinkIndex: l.Attrs().Index, Dst: prefixNet(p), Table: table, Scope: netlink.SCOPE_LINK}
			if err := netlink.RouteReplace(rt); err != nil {
				results[c.name] = fmt.Errorf("route %s: %w", p, err)
				continue
			}
			rule := netlink.NewRule()
			rule.Family, rule.Priority, rule.Table = fam, prefTunnel, table
			rule.Dst = prefixNet(p)
			if err := netlink.RuleAdd(rule); err != nil && !errors.Is(err, unix.EEXIST) {
				results[c.name] = fmt.Errorf("rule %s: %w", p, err)
			}
		}
	}
	return errAcc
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
	if err != nil {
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
	a := addr.As16()
	copy(b[8:], a[:])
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
							for p.Next() {
								switch p.Type() {
								case unix.WGPEER_A_RX_BYTES:
									rx += int64(p.Uint64())
								case unix.WGPEER_A_TX_BYTES:
									tx += int64(p.Uint64())
								case unix.WGPEER_A_LAST_HANDSHAKE_TIME:
									b := p.Bytes()
									if len(b) >= 16 {
										sec := int64(binary.NativeEndian.Uint64(b[0:]))
										nsec := int64(binary.NativeEndian.Uint64(b[8:]))
										if ms := sec*1000 + nsec/1e6; ms > hs {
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
	}
}
