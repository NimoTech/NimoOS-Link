//go:build linux

// Command mobileclient runs the end-to-end checks (e2e/netns.sh with
// CLIENT=mobile) through the mobile library, the way the apps use it: only
// its exported API, with the tunnel device made here, as VpnService or
// NEPacketTunnelProvider make it, and handed over as a descriptor. It is a
// test program: it prints what the command line prints where netns.sh
// looks.
//
//	mobileclient [--trace] up    connect with the pairing in $NIMOLINK_CONFIG
//	mobileclient status          the running tunnel, as `nimolink status` says it
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	nimolink "github.com/NimoTech/NimoOS-Link/nimolink/mobile"
)

const (
	ifName     = "nimolink0"
	pathFile   = "/run/nimolink.path"        // "<type> <endpoint>", as the command line writes it
	statusFile = "/run/nimolink-mobile.json" // the last Status, for `status`
	staleAfter = 3 * time.Minute             // as the command line
)

// pairing is the command line's config.json (what `nimolink pair` saved).
type pairing struct {
	NAS           string   `json:"nas"`
	DeviceID      int      `json:"device_id"`
	DeviceToken   string   `json:"device_token"`
	PrivateKey    string   `json:"private_key"`
	NASPublicKey  string   `json:"nas_public_key"`
	NASAddress    string   `json:"nas_address"`
	ClientAddress string   `json:"client_address"`
	Subnet        string   `json:"subnet"`
	Port          int      `json:"port"`
	Endpoints     []string `json:"endpoints"`
	RemoteURL     string   `json:"remote_url"`
	Keepalive     int      `json:"keepalive"`
	MTU           int      `json:"mtu"`
	STUNServer    string   `json:"stun_server,omitempty"`
}

func main() {
	args := os.Args[1:]
	trace := false
	if len(args) > 0 && args[0] == "--trace" {
		trace, args = true, args[1:]
	}
	var err error
	switch {
	case len(args) == 1 && args[0] == "up":
		err = up(trace)
	case len(args) == 1 && args[0] == "status":
		err = status()
	default:
		fmt.Fprintln(os.Stderr, "usage: mobileclient [--trace] up | mobileclient status")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadPairing() (pairing, error) {
	dir := os.Getenv("NIMOLINK_CONFIG")
	if dir == "" {
		d, err := os.UserConfigDir()
		if err != nil {
			return pairing{}, err
		}
		dir = filepath.Join(d, "nimolink")
	}
	var p pairing
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return p, fmt.Errorf("no pairing (run `nimolink pair` first): %v", err)
	}
	return p, json.Unmarshal(b, &p)
}

// libraryConfig is the configuration JSON of design §3.3.
func libraryConfig(p pairing, trace bool) (string, error) {
	host := p.NAS
	if u, err := url.Parse(p.NAS); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	level := "info"
	if trace {
		level = "debug"
	}
	b, err := json.Marshal(map[string]interface{}{
		"pairing": map[string]interface{}{
			"device_id": p.DeviceID, "device_token": p.DeviceToken, "nas_public_key": p.NASPublicKey,
			"nas_address": p.NASAddress, "client_address": p.ClientAddress, "subnet": p.Subnet,
			"port": p.Port, "endpoints": p.Endpoints, "remote_url": p.RemoteURL,
			"keepalive": p.Keepalive, "mtu": p.MTU, "stun_server": p.STUNServer,
		},
		"private_key": p.PrivateKey,
		"pair_host":   host,
		"options":     map[string]interface{}{"log_level": level, "path_mode": "auto"},
	})
	return string(b), err
}

// openTUN makes the tunnel device as Android's VpnService gives it: a TUN
// without packet information or virtio headers.
func openTUN(name string) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("TUNSETIFF %s: %v", name, err)
	}
	return fd, nil
}

func ipCmd(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

// network is the network JSON of design §3.4 from this machine's
// interfaces (the tunnel's own left out), and a key that changes with it.
func network() (string, string) {
	type entry struct {
		Addr  string `json:"addr"`
		Iface string `json:"iface"`
	}
	var addrs []entry
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Name == ifName || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := ifc.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				addrs = append(addrs, entry{Addr: n.String(), Iface: ifc.Name})
			}
		}
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Iface+addrs[i].Addr < addrs[j].Iface+addrs[j].Addr })
	kind := nimolink.NetworkEthernet
	if len(addrs) == 0 {
		kind = nimolink.NetworkNone
	}
	b, _ := json.Marshal(map[string]interface{}{"kind": kind, "addresses": addrs})
	return string(b), string(b)
}

// host is the library's Host: it prints what `nimolink up` prints.
type host struct {
	nas     string
	trace   bool
	mu      sync.Mutex
	shown   string // the path last printed
	said    bool   // "connected" printed
	stopped chan struct{}
	once    sync.Once
}

// Nothing but the NAS's network goes into the tunnel here: no socket needs
// keeping out of it.
func (h *host) Protect(int) bool { return true }

// The system's resolver (in netns.sh: the namespace's resolv.conf).
func (h *host) Resolve(string) string { return "" }

func (h *host) OnStatus(s *nimolink.Status) { h.update(s) }

// update writes the status for `status`; then, once the tunnel is ready
// (a handshake on its current path), a new path and the first "connected".
// In that order: when netns.sh reads a path or "connected", `status` already
// says it. (On a new path WireGuard has a new peer, without a handshake for
// a moment: the path is told when the library says it is ready.)
func (h *host) update(s *nimolink.Status) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s.State == nimolink.StateStopped {
		return
	}
	writeFile(statusFile, mustJSON(s))
	if s.State != nimolink.StateReady {
		return
	}
	if p := s.Path + " " + s.Endpoint; p != h.shown {
		h.shown = p
		writeFile(pathFile, []byte(p+"\n"))
		fmt.Printf("path: %s\n", p)
	}
	if !h.said {
		h.said = true
		fmt.Printf("connected: open http://%s/\n", h.nas)
	}
}

func (h *host) OnEvent(e *nimolink.Event) {
	switch e.Kind {
	case nimolink.KindRepairRequired, nimolink.KindRelayUnsupported, nimolink.KindConnectUnsupported, nimolink.KindNASKeyChanged:
		fmt.Println(e.Message)
	case nimolink.KindStopped:
		fmt.Printf("stopped: %s: %s\n", e.Code, e.Message)
		h.once.Do(func() { close(h.stopped) })
	}
}

// Log: lines for people on stdout, as the command line; with --trace the
// debug lines on stderr.
func (h *host) Log(level int, line string) {
	switch {
	case level >= nimolink.LogInfo:
		fmt.Println(line)
	case h.trace:
		fmt.Fprintln(os.Stderr, line)
	}
}

func up(trace bool) error {
	if os.Geteuid() != 0 {
		return errors.New("up creates a network interface: run it as root")
	}
	p, err := loadPairing()
	if err != nil {
		return err
	}
	cfg, err := libraryConfig(p, trace)
	if err != nil {
		return err
	}
	if err := nimolink.CheckConfig(cfg); err != nil {
		return err
	}
	_, subnet, err := net.ParseCIDR(p.Subnet)
	if err != nil {
		return err
	}
	ones, _ := subnet.Mask.Size()
	mtu := p.MTU
	if mtu <= 0 {
		mtu = 1280
	}
	fd, err := openTUN(ifName)
	if err != nil {
		return fmt.Errorf("cannot create %s: %v", ifName, err)
	}
	defer unix.Close(fd) // the app's descriptor: the library works on its own copy
	if err := ipCmd("address", "replace", p.ClientAddress+"/"+strconv.Itoa(ones), "dev", ifName); err != nil {
		return err
	}
	if err := ipCmd("link", "set", "dev", ifName, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	_ = os.Remove(pathFile) // one left by a killed run is not ours
	_ = os.Remove(statusFile)
	defer os.Remove(pathFile)
	defer os.Remove(statusFile)

	h := &host{nas: p.NASAddress, trace: trace, stopped: make(chan struct{})}
	tn := nimolink.NewTunnel(h)
	nw, key := network()
	if err := tn.Start(cfg, fd, nw); err != nil {
		return err
	}
	fmt.Printf("tunnel up: this device is %s, the NAS is %s (nimolink-mobile %s)\n", p.ClientAddress, p.NASAddress, nimolink.Version())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	poll := time.NewTicker(500 * time.Millisecond)
	defer poll.Stop()
	lastNet := time.Now()
loop:
	for {
		select {
		case <-sig:
			tn.Stop()
			break loop
		case <-h.stopped:
			break loop
		case <-poll.C:
			h.update(tn.Status()) // handshake times and bytes move without a new status
			if time.Since(lastNet) >= 5*time.Second {
				lastNet = time.Now()
				if nw, k := network(); k != key {
					key = k
					fmt.Fprintf(os.Stderr, "network changed: %s\n", nw)
					if err := tn.NetworkChanged(nw); err != nil {
						fmt.Fprintln(os.Stderr, "NetworkChanged:", err)
					}
				}
			}
		}
	}
	select {
	case <-h.stopped:
	case <-time.After(10 * time.Second):
		fmt.Fprintln(os.Stderr, "no stopped event 10 s after Stop")
	}
	fmt.Println("tunnel down")
	return nil
}

// status prints what `nimolink status` prints, from what up last wrote.
func status() error {
	b, err := os.ReadFile(statusFile)
	if err != nil {
		return errors.New("the tunnel is not up (start it with `mobileclient up`)")
	}
	var s nimolink.Status
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	fmt.Println(statusLine(s, time.Now()))
	if p, err := os.ReadFile(pathFile); err == nil && len(strings.TrimSpace(string(p))) > 0 {
		fmt.Printf("path: %s\n", strings.TrimSpace(string(p)))
	}
	return nil
}

// statusLine is the command line's status line, from a Status.
func statusLine(s nimolink.Status, now time.Time) string {
	last := time.UnixMilli(s.LastHandshakeMs)
	switch {
	case s.LastHandshakeMs == 0:
		return fmt.Sprintf("no handshake yet with %s — the NAS did not answer (wrong address, port blocked, or this device was removed)", s.Endpoint)
	case now.Sub(last) > staleAfter:
		return fmt.Sprintf("stale: last handshake %s ago with %s — the NAS stopped answering", now.Sub(last).Round(time.Second), s.Endpoint)
	}
	how := "direct to " + s.Endpoint
	if s.Path == nimolink.PathRelay {
		how = "over the relay"
	}
	return fmt.Sprintf("%s, handshake %s ago, received %d bytes, sent %d bytes",
		how, now.Sub(last).Round(time.Second), s.RxBytes, s.TxBytes)
}

func mustJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

// writeFile replaces name at once: `status` never reads half of it.
func writeFile(name string, b []byte) {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err == nil {
		_ = os.Rename(tmp, name)
	}
}
