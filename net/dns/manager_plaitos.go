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
// File format, one route per line: "<domain> <nameserver> [<nameserver>...]".
type plaitOSManager struct {
	logf logger.Logf
	path string
}

func newPlaitOSManager(logf logger.Logf, path string) *plaitOSManager {
	return &plaitOSManager{logf: logf, path: path}
}

func (m *plaitOSManager) SetDNS(cfg OSConfig) error {
	var buf bytes.Buffer
	if len(cfg.Nameservers) > 0 {
		var ns []string
		for _, a := range cfg.Nameservers {
			ns = append(ns, a.String())
		}
		for _, d := range cfg.MatchDomains {
			fmt.Fprintf(&buf, "%s %s\n", strings.TrimSuffix(string(d), "."), strings.Join(ns, " "))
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
