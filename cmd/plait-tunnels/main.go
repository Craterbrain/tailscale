// Copyright (c) PlaitOS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

// plait-tunnels is PlaitOS's system tunnel daemon. It runs Tailscale (tailscaled) and kernel
// WireGuard interfaces side by side, as part of the system rather than as an Android VPN: each
// carries only its own networks (the tailnet, a tunnel's AllowedIPs), routed by policy rules that
// sit ahead of netd's, so Wi-Fi/mobile data, a VPN app and both tunnels all work at once. One
// WireGuard tunnel whose AllowedIPs include a default route can carry all other traffic too (a full
// tunnel); the local networks stay on Wi-Fi (wg.go).
//
// It is started by init (plait_tunnels.rc) as root in its own SELinux domain and is driven by
// files in /data/plait/tunnels, which Shield writes through Plait Broker:
//
//	desired.json          {"tailscale": true, "wireguard": ["home"]}
//	wireguard/<name>.conf wg-quick style configs
//
// and it writes:
//
//	status.json           what is up, counters, errors (read by Shield)
//	dns/wireguard         split DNS routes for the resolver (tailscaled writes dns/tailscale)
//	tailscaled.sock       Tailscale's LocalAPI (the `tailscale` CLI, run by Broker for Shield)
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	_ "tailscale.com/feature/androiddns" // name lookups through Android's resolver (no resolv.conf)
)

var (
	baseDir   = flag.String("dir", "/data/plait/tunnels", "state and control directory")
	tailscale = flag.String("tailscaled", "/system_ext/bin/tailscaled", "tailscaled binary")
)

type desired struct {
	Tailscale bool     `json:"tailscale"`
	WireGuard []string `json:"wireguard"`
}

type tunnelStatus struct {
	Up        bool   `json:"up"`
	Interface string `json:"interface,omitempty"`
	Rx        int64  `json:"rx"`
	Tx        int64  `json:"tx"`
	Handshake int64  `json:"handshake"` // unix millis of the newest handshake, 0 = none yet
	Error     string `json:"error,omitempty"`
	Full      bool   `json:"full,omitempty"` // carries all traffic but the local networks
}

type status struct {
	Tailscale struct {
		Running bool   `json:"running"`
		Error   string `json:"error,omitempty"`
	} `json:"tailscale"`
	WireGuard map[string]*tunnelStatus `json:"wireguard"`
	Updated   int64                    `json:"updated"`
}

func path(p ...string) string { return filepath.Join(append([]string{*baseDir}, p...)...) }

func main() {
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("plait-tunnels: ")
	for _, d := range []string{"", "wireguard", "dns", "tailscale", "tmp"} {
		os.MkdirAll(path(d), 0o771)
	}
	os.Chmod(path("dns"), 0o755)
	os.Chmod(path("tailscale"), 0o700)
	d := &daemon{status: status{WireGuard: map[string]*tunnelStatus{}}}
	d.run()
}

type daemon struct {
	mu        sync.Mutex
	status    status
	lastSig   string // what the last reconcile applied
	ts        *exec.Cmd
	tsDone    chan struct{} // closed when ts exits
	tsBackoff time.Duration
	tsNext    time.Time // after a crash, tailscaled starts again no sooner than this
	retryAt   time.Time // a tunnel failed (often: no network yet to look up its endpoint)
	resolveAt time.Time // next check for tunnels whose endpoint name may point elsewhere now
	resolving atomic.Bool
	wg        *wgState
}

// run polls the control files every two seconds (cheap: two stats) and reconciles on change.
// Status counters are refreshed every five seconds while a WireGuard tunnel is up.
func (d *daemon) run() {
	d.wg = newWGState()
	d.cleanupStale()
	var lastStatus time.Time
	for {
		want := readDesired()
		sig := d.signature(want)
		if sig != d.lastSig || (!d.retryAt.IsZero() && time.Now().After(d.retryAt)) {
			d.lastSig = sig
			d.retryAt = time.Time{}
			if d.reconcileWireGuard(want) {
				d.retryAt = time.Now().Add(30 * time.Second)
			}
			d.writeStatus()
		}
		d.superviseTailscale(want.Tailscale)
		d.fixSocket()
		if len(d.wg.up) > 0 && time.Now().After(d.resolveAt) {
			d.resolveAt = time.Now().Add(time.Minute)
			d.mu.Lock()
			stale := d.wg.staleEndpoints(3 * time.Minute)
			d.mu.Unlock()
			if len(stale) > 0 && d.resolving.CompareAndSwap(false, true) {
				// Lookups can take seconds each: never on the loop that applies the user's changes
				go func() {
					defer d.resolving.Store(false)
					for _, p := range stale {
						p.refresh()
					}
				}()
			}
		}
		if d.wg.lanChanged() {
			// another Wi-Fi, a new address: the full tunnel's local-network throws follow it
			results := map[string]error{}
			d.wg.syncRouting(results)
			for name, err := range results {
				log.Printf("%s: %v", name, err)
			}
		}
		if len(d.wg.up) > 0 && time.Since(lastStatus) > 5*time.Second {
			d.mu.Lock()
			d.wg.refreshCounters(d.status.WireGuard)
			d.mu.Unlock()
			d.writeStatus()
			lastStatus = time.Now()
		}
		time.Sleep(2 * time.Second)
	}
}

func readDesired() desired {
	var want desired
	b, err := os.ReadFile(path("desired.json"))
	if err == nil {
		json.Unmarshal(b, &want)
	}
	sort.Strings(want.WireGuard)
	return want
}

// signature changes when the wanted tunnels or any of their configs change.
func (d *daemon) signature(want desired) string {
	var sb strings.Builder
	for _, n := range want.WireGuard {
		fi, err := os.Stat(path("wireguard", n+".conf"))
		if err == nil {
			fmt.Fprintf(&sb, "%s:%d:%d;", n, fi.Size(), fi.ModTime().UnixNano())
		} else {
			fmt.Fprintf(&sb, "%s:missing;", n)
		}
	}
	return sb.String()
}

// reconcileWireGuard reports whether a tunnel failed in a way worth retrying.
func (d *daemon) reconcileWireGuard(want desired) bool {
	var tunnels []*wgConfig
	errs := map[string]string{}
	for _, name := range want.WireGuard {
		if !validName(name) {
			errs[name] = "invalid tunnel name"
			continue
		}
		b, err := os.ReadFile(path("wireguard", name+".conf"))
		if err != nil {
			errs[name] = "config not found"
			continue
		}
		c, err := parseConfig(name, string(b))
		if err != nil {
			errs[name] = err.Error()
			continue
		}
		tunnels = append(tunnels, c)
	}
	results := d.wg.apply(tunnels)
	retry := false
	st := map[string]*tunnelStatus{}
	for name, e := range errs {
		st[name] = &tunnelStatus{Error: e}
	}
	for _, c := range tunnels {
		s := &tunnelStatus{Interface: c.ifname, Full: c.name == d.wg.full}
		if err := results[c.name]; err != nil {
			s.Error = err.Error()
			retry = true
		} else {
			s.Up = true
		}
		st[c.name] = s
	}
	d.mu.Lock()
	d.status.WireGuard = st
	d.wg.refreshCounters(st)
	d.mu.Unlock()
	writeAtomically(path("dns", "wireguard"), []byte(wireGuardDNS(tunnels, d.wg.full)), 0o644)
	return retry
}

func validName(n string) bool {
	if n == "" || len(n) > 15 {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_=+.-", r)) {
			return false
		}
	}
	return true
}

// wireGuardDNS: a tunnel's DNS servers answer for its search domains (the non-address entries of
// DNS=). A split tunnel that lists servers but no domains does not take over the phone's DNS; the
// full tunnel (full) does: a root route "." sends every name to its servers, so lookups do not
// leave outside the tunnel (the resolver still lets the network stack's own checks use the
// network's DNS). Each route names the tunnel's interface: the resolver sends those queries on
// it and nowhere else. Routes stay while the tunnel is wanted, even when it is down or failing:
// then the lookup fails (no interface, or a server WireGuard has no peer for) instead of the name
// going to the public resolver. Only turning the tunnel off releases its names.
func wireGuardDNS(tunnels []*wgConfig, full string) string {
	var sb strings.Builder
	for _, c := range tunnels {
		var ns []string
		for _, a := range c.dnsServers {
			ns = append(ns, a.String())
		}
		if len(ns) == 0 {
			continue
		}
		for _, dom := range c.dnsDomains {
			fmt.Fprintf(&sb, "%s %%%s %s\n", dom, c.ifname, strings.Join(ns, " "))
		}
		if c.name == full {
			fmt.Fprintf(&sb, ". %%%s %s\n", c.ifname, strings.Join(ns, " "))
		}
	}
	return sb.String()
}

// fixSocket lets Plait Broker (uid shell) use tailscaled's LocalAPI: tailscaled makes its socket
// root-only. Only the shell SELinux domain may connect to it (plait_tunnels.te).
func (d *daemon) fixSocket() {
	sock := path("tailscaled.sock")
	fi, err := os.Stat(sock)
	if err != nil {
		return
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if ok && st.Gid == shellGID && fi.Mode().Perm() == 0o660 {
		return
	}
	os.Chown(sock, 0, shellGID)
	os.Chmod(sock, 0o660)
}

const shellGID = 2000

// superviseTailscale starts tailscaled when wanted, restarts it (with backoff) if it exits, and
// stops it when no longer wanted.
func (d *daemon) superviseTailscale(want bool) {
	running := false
	if d.ts != nil {
		select {
		case <-d.tsDone:
		default:
			running = true
		}
	}
	switch {
	case want && !running:
		d.mu.Lock()
		next := d.tsNext
		d.mu.Unlock()
		if time.Now().Before(next) {
			return // crashed recently: wait, without holding up WireGuard changes
		}
		os.Remove(path("tailscaled.sock")) // a fresh socket, with fresh permissions (fixSocket)
		cmd := exec.Command(*tailscale,
			"--state="+path("tailscale", "tailscaled.state"),
			"--statedir="+path("tailscale"),
			"--socket="+path("tailscaled.sock"),
			"--tun=tailscale0",
			"--port=41641",
			"--no-logs-no-support",
		)
		cmd.Env = append(os.Environ(),
			"TS_PLAITOS=1",
			"TS_PLAITOS_DNS_FILE="+path("dns", "tailscale"),
			"TMPDIR="+path("tmp"),
			"HOME="+path("tailscale"),
		)
		tsLog := &lastError{}
		cmd.Stdout, cmd.Stderr = logWriter{tag: "tailscaled", last: tsLog}, logWriter{tag: "tailscaled", last: tsLog}
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		if err := cmd.Start(); err != nil {
			d.mu.Lock()
			d.status.Tailscale.Error = err.Error()
			d.tsBackoff = min(max(2*d.tsBackoff, 5*time.Second), 5*time.Minute)
			d.tsNext = time.Now().Add(d.tsBackoff)
			d.mu.Unlock()
			d.writeStatus()
			return
		}
		d.ts = cmd
		done := make(chan struct{})
		d.tsDone = done
		d.mu.Lock()
		d.status.Tailscale.Running, d.status.Tailscale.Error = true, ""
		d.mu.Unlock()
		d.writeStatus()
		started := time.Now()
		go func() {
			err := cmd.Wait()
			defer close(done)
			d.mu.Lock()
			defer d.mu.Unlock()
			if time.Since(started) > time.Minute {
				d.tsBackoff = 0
			} else {
				d.tsBackoff = min(max(2*d.tsBackoff, 5*time.Second), 5*time.Minute)
			}
			d.tsNext = time.Now().Add(d.tsBackoff)
			// Its DNS routes stay while Tailscale is wanted: with tailscale0 gone, tailnet names fail
			// rather than reaching the public resolver. Turning Tailscale off clears them.
			d.status.Tailscale.Running = false
			if err != nil {
				// init sends our own log nowhere: Shield shows why it stopped
				d.status.Tailscale.Error = "tailscaled exited: " + err.Error()
				if line := tsLog.get(); line != "" {
					d.status.Tailscale.Error = "tailscaled stopped: " + line
				}
			}
			d.writeStatusLocked()
		}()
	case !want && running:
		d.ts.Process.Signal(syscall.SIGTERM)
		select {
		case <-d.tsDone:
		case <-time.After(10 * time.Second):
			d.ts.Process.Kill()
		}
		<-d.tsDone
		d.ts = nil
		d.tsBackoff = 0
		d.tsNext = time.Time{}
		d.mu.Lock()
		d.status.Tailscale.Running, d.status.Tailscale.Error = false, ""
		d.mu.Unlock()
		writeAtomically(path("dns", "tailscale"), nil, 0o644)
		d.writeStatus()
	case !want && !running && d.ts != nil:
		// it exited on its own and is no longer wanted: forget it
		d.ts = nil
		d.tsBackoff = 0
		d.tsNext = time.Time{}
		writeAtomically(path("dns", "tailscale"), nil, 0o644)
	}
}

// cleanupStale removes what a previous run left behind (after a crash): our interfaces, rules and
// DNS routes. tailscaled cleans up its own on start.
func (d *daemon) cleanupStale() {
	d.wg.apply(nil)
	// Names of tunnels still wanted stay routed (failing closed) until they are up again
	if !readDesired().Tailscale {
		writeAtomically(path("dns", "tailscale"), nil, 0o644)
	}
}

func (d *daemon) writeStatus() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writeStatusLocked()
}

func (d *daemon) writeStatusLocked() {
	d.status.Updated = time.Now().UnixMilli()
	b, _ := json.MarshalIndent(d.status, "", "  ")
	writeAtomically(path("status.json"), b, 0o644)
}

func writeAtomically(p string, data []byte, mode os.FileMode) error {
	if old, err := os.ReadFile(p); err == nil && string(old) == string(data) {
		return nil
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	os.Chmod(tmp, mode)
	return os.Rename(tmp, p)
}

type logWriter struct {
	tag  string
	last *lastError // remembers the newest line that reports an error, if set
}

func (w logWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		log.Printf("%s: %s", w.tag, line)
		if w.last != nil && strings.Contains(strings.ToLower(line), "error") {
			w.last.set(line)
		}
	}
	return len(p), nil
}

// lastError: a child's newest error line, for the status file.
type lastError struct {
	mu   sync.Mutex
	line string
}

func (l *lastError) set(line string) {
	// drop Go's log timestamp ("2026/12/09 15:39:11 ")
	if len(line) > 20 && line[4] == '/' && line[7] == '/' && line[10] == ' ' {
		line = line[20:]
	}
	if len(line) > 300 {
		line = line[:300] + "…"
	}
	l.mu.Lock()
	l.line = line
	l.mu.Unlock()
}

func (l *lastError) get() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.line
}
