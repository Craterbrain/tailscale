// Copyright (c) PlaitOS
// SPDX-License-Identifier: BSD-3-Clause

package main

import "testing"

const sample = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk= # comment
Address = 10.66.0.2/32, fd00::2
DNS = 10.66.0.1, lab.home.arpa.
MTU = 1380

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = vpn.example.com:51820
AllowedIPs = 10.66.0.0/24, 192.168.1.7/24, 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`

func TestParseConfig(t *testing.T) {
	c, err := parseConfig("lab", sample)
	if err != nil {
		t.Fatal(err)
	}
	if c.mtu != 1380 || len(c.addresses) != 2 || c.addresses[1].Bits() != 128 {
		t.Errorf("interface: mtu %d addresses %v", c.mtu, c.addresses)
	}
	if len(c.dnsServers) != 1 || len(c.dnsDomains) != 1 || c.dnsDomains[0] != "lab.home.arpa" {
		t.Errorf("dns: %v %v", c.dnsServers, c.dnsDomains)
	}
	p := c.peers[0]
	if p.keepalive != 25 || p.endpoint != "vpn.example.com:51820" || len(p.allowed) != 4 {
		t.Errorf("peer: %+v", p)
	}
	// default routes make it a full tunnel instead of split routes; host bits are masked
	if len(c.routes) != 2 || c.routes[1].String() != "192.168.1.0/24" || !c.fullV4 || !c.fullV6 || !c.full() {
		t.Errorf("routes %v full %v/%v", c.routes, c.fullV4, c.fullV6)
	}
	if len(c.ifname) > 15 || c.ifname != ifnameFor("lab") {
		t.Errorf("ifname %q", c.ifname)
	}
}

func TestParseConfigErrors(t *testing.T) {
	for _, bad := range []string{
		"[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n", // no key
		"[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\n",        // no peer
		"[Interface]\nPrivateKey = short\n",
		"[Wat]\n",
	} {
		if _, err := parseConfig("x", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if validName("../etc") || validName("a b") || !validName("home_2") {
		t.Error("validName")
	}
}

func TestRangesAndDNSRoutes(t *testing.T) {
	base := "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\n"
	peer := "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 10.66.0.0/24\n"
	for _, bad := range []string{"Endpoint = 1.2.3.4:65536\n", "Endpoint = 1.2.3.4:0\n", "PersistentKeepalive = 70000\n"} {
		if _, err := parseConfig("x", base+peer+bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// Every DNS route names the tunnel's interface; the resolver binds to it, so even a server the
	// tunnel does not route can only fail (WireGuard has no peer for it), never leave in the clear
	c, err := parseConfig("x", base+"DNS = 10.66.0.1, 8.8.8.8, lab.home.arpa\n"+peer)
	if err != nil {
		t.Fatal(err)
	}
	// kept even when the tunnel failed: its names must not fall back to the public resolver
	got := wireGuardDNS([]*wgConfig{c}, "")
	want := "lab.home.arpa %" + c.ifname + " 10.66.0.1 8.8.8.8\n"
	if got != want {
		t.Errorf("dns routes %q, want %q", got, want)
	}
	c2, _ := parseConfig("y", base+"DNS = 10.66.0.1\n"+peer)
	if got := wireGuardDNS([]*wgConfig{c2}, ""); got != "" {
		t.Errorf("servers without domains took over DNS: %q", got)
	}
	// the full tunnel takes every name (a root route), after its own domains
	if got, want := wireGuardDNS([]*wgConfig{c, c2}, "y"), want+". %"+c2.ifname+" 10.66.0.1\n"; got != want {
		t.Errorf("full tunnel dns %q, want %q", got, want)
	}
	if c2.full() {
		t.Error("split config counted as full")
	}
	if !c.hasNamedEndpoint() == true && c.peers[0].endpoint != "" {
		t.Error("hasNamedEndpoint")
	}
}
