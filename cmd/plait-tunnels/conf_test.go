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
	// split only: default routes are kept for WireGuard but not routed; host bits are masked
	if len(c.routes) != 2 || c.routes[1].String() != "192.168.1.0/24" || len(c.skipped) != 2 {
		t.Errorf("routes %v skipped %v", c.routes, c.skipped)
	}
	if len(c.ifname) > 15 || c.ifname != ifnameFor("lab") {
		t.Errorf("ifname %q", c.ifname)
	}
}

func TestParseConfigErrors(t *testing.T) {
	for _, bad := range []string{
		"[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n", // no key
		"[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\n",       // no peer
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
