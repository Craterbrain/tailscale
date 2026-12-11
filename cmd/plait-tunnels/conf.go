// Copyright (c) PlaitOS
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type wgPeer struct {
	publicKey [32]byte
	psk       *[32]byte
	endpoint  string // host:port, resolved when the tunnel comes up
	keepalive int
	allowed   []netip.Prefix // every AllowedIP: what WireGuard accepts from and sends to this peer
}

type wgConfig struct {
	name       string
	ifname     string
	privateKey [32]byte
	listenPort int
	mtu        int
	addresses  []netip.Prefix
	dnsServers []netip.Addr
	dnsDomains []string
	peers      []wgPeer
	routes     prefixes // AllowedIPs the phone routes into the tunnel (split routes, never a default route)
	fullV4     bool     // AllowedIPs has 0.0.0.0/0: a full tunnel for IPv4
	fullV6     bool     // AllowedIPs has ::/0: a full tunnel for IPv6
	text       string   // the config as read, to tell whether it changed
}

type prefixes []netip.Prefix

func (ps prefixes) contains(a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// hasNamedEndpoint: a peer's endpoint is a host name (looked up when the tunnel comes up).
func (c *wgConfig) hasNamedEndpoint() bool {
	for _, p := range c.peers {
		if host, _, err := net.SplitHostPort(p.endpoint); err == nil {
			if _, err := netip.ParseAddr(host); err != nil {
				return true
			}
		}
	}
	return false
}

func portNumber(v string, allowZero bool) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 || (n == 0 && !allowZero) {
		return 0, fmt.Errorf("%q is not a port number", v)
	}
	return n, nil
}

// ifnameFor gives each tunnel a stable interface name that cannot collide with Android's own
// ("wgp" and 6 hex digits; tunnel names may be up to 15 characters, as long as an interface name).
func ifnameFor(name string) string {
	h := fnv.New32a()
	h.Write([]byte(name))
	return fmt.Sprintf("wgp%06x", h.Sum32()&0xffffff)
}

func key(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return k, fmt.Errorf("not a WireGuard key")
	}
	copy(k[:], b)
	return k, nil
}

func list(v string) []string {
	var out []string
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// parseConfig reads a wg-quick style config: [Interface] PrivateKey, Address, DNS, MTU, ListenPort
// and [Peer] PublicKey, PresharedKey, AllowedIPs, Endpoint, PersistentKeepalive. wg-quick's other
// keys (Table, PreUp, ...) and the Android app's IncludedApplications/ExcludedApplications are
// ignored: these tunnels are for the whole phone.
func parseConfig(name, text string) (*wgConfig, error) {
	c := &wgConfig{name: name, ifname: ifnameFor(name), text: text}
	section := ""
	var peer *wgPeer
	havePrivate := false
	for i, raw := range strings.Split(text, "\n") {
		line := raw
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				c.peers = append(c.peers, wgPeer{})
				peer = &c.peers[len(c.peers)-1]
			} else if section != "interface" {
				return nil, fmt.Errorf("line %d: unknown section [%s]", i+1, section)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", i+1)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		var err error
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				c.privateKey, err = key(v)
				havePrivate = err == nil
			case "address":
				for _, a := range list(v) {
					p, perr := netip.ParsePrefix(a)
					if perr != nil {
						addr, aerr := netip.ParseAddr(a)
						if aerr != nil {
							return nil, fmt.Errorf("line %d: bad address %q", i+1, a)
						}
						p = netip.PrefixFrom(addr, addr.BitLen())
					}
					c.addresses = append(c.addresses, p)
				}
			case "dns":
				for _, d := range list(v) {
					if a, aerr := netip.ParseAddr(d); aerr == nil {
						c.dnsServers = append(c.dnsServers, a)
					} else {
						c.dnsDomains = append(c.dnsDomains, strings.ToLower(strings.Trim(d, ".")))
					}
				}
			case "mtu":
				c.mtu, err = strconv.Atoi(v)
				if err == nil && (c.mtu < 576 || c.mtu > 9000) {
					err = fmt.Errorf("%d is out of range", c.mtu)
				}
			case "listenport":
				c.listenPort, err = portNumber(v, true)
			}
		case "peer":
			switch k {
			case "publickey":
				peer.publicKey, err = key(v)
			case "presharedkey":
				var psk [32]byte
				psk, err = key(v)
				peer.psk = &psk
			case "allowedips":
				for _, a := range list(v) {
					p, perr := netip.ParsePrefix(a)
					if perr != nil {
						return nil, fmt.Errorf("line %d: bad AllowedIPs entry %q", i+1, a)
					}
					peer.allowed = append(peer.allowed, p.Masked())
				}
			case "endpoint":
				_, port, serr := net.SplitHostPort(v)
				if serr != nil {
					err = serr
				} else {
					_, err = portNumber(port, false)
				}
				peer.endpoint = v
			case "persistentkeepalive":
				if v != "off" {
					peer.keepalive, err = strconv.Atoi(v)
					if err == nil && (peer.keepalive < 0 || peer.keepalive > 65535) {
						err = fmt.Errorf("%d is out of range", peer.keepalive)
					}
				}
			}
		default:
			return nil, fmt.Errorf("line %d: %s outside a section", i+1, k)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %s: %v", i+1, k, err)
		}
	}
	if !havePrivate {
		return nil, fmt.Errorf("no PrivateKey in [Interface]")
	}
	if len(c.addresses) == 0 {
		return nil, fmt.Errorf("no Address in [Interface]")
	}
	if len(c.peers) == 0 {
		return nil, fmt.Errorf("no [Peer]")
	}
	for _, p := range c.peers {
		if p.publicKey == ([32]byte{}) {
			return nil, fmt.Errorf("a [Peer] has no PublicKey")
		}
		for _, a := range p.allowed {
			if a.Bits() == 0 {
				// a default route: the full-tunnel rule carries it (wg.go), not a split route
				if a.Addr().Is4() {
					c.fullV4 = true
				} else {
					c.fullV6 = true
				}
				continue
			}
			c.routes = append(c.routes, a)
		}
	}
	if c.mtu == 0 {
		c.mtu = 1420
	}
	return c, nil
}

// full: the tunnel carries all traffic (of at least one address family), not only its networks.
func (c *wgConfig) full() bool { return c.fullV4 || c.fullV6 }
