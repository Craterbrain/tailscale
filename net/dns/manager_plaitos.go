// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package dns

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tailscale.com/types/logger"
)

// plaitOSManager is the DNS configurator when tailscaled runs as PlaitOS's system tunnel daemon
// (TS_PLAITOS_DNS_FILE set). Android has no resolv.conf: its resolver (DnsResolver in netd) reads
// this file and sends queries for the listed domains to the listed nameservers, which sit inside
// the tunnel (normally 100.100.100.100). Only split DNS: a configuration without match domains
// (Tailscale overriding all of the phone's DNS) writes nothing, so the phone keeps its own DNS.
//
// File format, one route per line: "<domain> %<interface> <nameserver> [<nameserver>...]". The
// resolver sends those queries on the tunnel's interface only, so they never leave it.
type plaitOSManager struct {
	logf   logger.Logf
	path   string
	ifname string
}

func newPlaitOSManager(logf logger.Logf, path, ifname string) *plaitOSManager {
	return &plaitOSManager{logf: logf, path: path, ifname: ifname}
}

func (m *plaitOSManager) SetDNS(cfg OSConfig) error {
	var buf bytes.Buffer
	if len(cfg.Nameservers) > 0 {
		var ns []string
		for _, a := range cfg.Nameservers {
			ns = append(ns, a.String())
		}
		domains := cfg.MatchDomains
		if len(domains) == 0 {
			// The tailnet overrides all DNS ("global nameservers"): PlaitOS keeps split DNS only, but the
			// tailnet's own names (MagicDNS, its search domains) still belong to it
			domains = cfg.SearchDomains
		}
		seen := map[string]bool{}
		for _, d := range domains {
			dom := strings.TrimSuffix(string(d), ".")
			if dom == "" || seen[dom] {
				continue
			}
			seen[dom] = true
			fmt.Fprintf(&buf, "%s %%%s %s\n", dom, m.ifname, strings.Join(ns, " "))
		}
	}
	return writeAtomically(m.path, buf.Bytes())
}

func writeAtomically(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dns-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (m *plaitOSManager) SupportsSplitDNS() bool { return true }

func (m *plaitOSManager) GetBaseConfig() (OSConfig, error) {
	return OSConfig{}, ErrGetBaseConfigNotSupported
}

func (m *plaitOSManager) Close() error { return writeAtomically(m.path, nil) }
