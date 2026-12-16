package nimolink

import (
	"io"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
	"github.com/NimoTech/NimoOS-Link/nimolink/internal/fakenas"
)

// away: a network that holds none of pairing's addresses (no home wait).
const away = `{"kind":"wifi","addresses":[{"addr":"192.0.2.10/24","iface":"wlan0"}]}`

// fakeHost records what the library tells the app.
type fakeHost struct {
	mu       sync.Mutex
	statuses []Status
	events   []Event
	logs     []string
	poke     chan struct{}
	forget   atomic.Bool // keep nothing from now on (the soak)
	// Set before Start: what the app does.
	onStatus func(*Status)
	onEvent  func(*Event)
	protect  func(fd int) bool   // nil: true
	resolve  func(string) string // nil: ""
}

func newHost() *fakeHost { return &fakeHost{poke: make(chan struct{}, 1)} }

func (h *fakeHost) Protect(fd int) bool {
	if h.protect != nil {
		return h.protect(fd)
	}
	return true
}

func (h *fakeHost) Resolve(host string) string {
	if h.resolve != nil {
		return h.resolve(host)
	}
	return ""
}

func (h *fakeHost) Log(level int, line string) { h.record(func() { h.logs = append(h.logs, line) }) }

// onStatus and onEvent are set before Start.
func (h *fakeHost) OnStatus(s *Status) {
	h.record(func() { h.statuses = append(h.statuses, *s) })
	if h.onStatus != nil {
		h.onStatus(s)
	}
}

func (h *fakeHost) OnEvent(e *Event) {
	h.record(func() { h.events = append(h.events, *e) })
	if h.onEvent != nil {
		h.onEvent(e)
	}
}

func (h *fakeHost) record(f func()) {
	h.mu.Lock()
	if !h.forget.Load() {
		f()
	}
	h.mu.Unlock()
	select {
	case h.poke <- struct{}{}:
	default:
	}
}

func (h *fakeHost) snapshot() ([]Status, []Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Status(nil), h.statuses...), append([]Event(nil), h.events...)
}

// waitFor waits until ok says yes about what was recorded.
func (h *fakeHost) waitFor(t *testing.T, d time.Duration, what string, ok func([]Status, []Event) bool) {
	t.Helper()
	end := time.After(d)
	for {
		if ss, es := h.snapshot(); ok(ss, es) {
			return
		}
		select {
		case <-h.poke:
		case <-time.After(100 * time.Millisecond):
		case <-end:
			ss, es := h.snapshot()
			t.Fatalf("%s: not within %s\nstatuses: %+v\nevents: %+v", what, d, lastStatuses(ss, 6), es)
		}
	}
}

func lastStatuses(ss []Status, n int) []Status {
	if len(ss) > n {
		return ss[len(ss)-n:]
	}
	return ss
}

func (h *fakeHost) waitEvent(t *testing.T, d time.Duration, kind string) Event {
	t.Helper()
	var got Event
	h.waitFor(t, d, "event "+kind, func(_ []Status, es []Event) bool {
		for _, e := range es {
			if e.Kind == kind {
				got = e
				return true
			}
		}
		return false
	})
	return got
}

func (h *fakeHost) count(kind string) int {
	_, es := h.snapshot()
	n := 0
	for _, e := range es {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// waitStatus waits for a status from now on that ok accepts.
func (h *fakeHost) waitStatus(t *testing.T, d time.Duration, what string, ok func(Status) bool) Status {
	t.Helper()
	ss, _ := h.snapshot()
	from := len(ss)
	var got Status
	h.waitFor(t, d, what, func(ss []Status, _ []Event) bool {
		for _, s := range ss[from:] {
			if ok(s) {
				got = s
				return true
			}
		}
		return false
	})
	return got
}

func ready(s Status) bool { return s.State == StateReady }

type rig struct {
	tn  *Tunnel
	h   *fakeHost
	nas *fakenas.NAS
	net *netstack.Net
}

// start runs a new Tunnel against nas over an in-memory TUN.
func start(t *testing.T, nas *fakenas.NAS, h *fakeHost, network string, edit func(*engine.Config, *options)) *rig {
	t.Helper()
	return startOn(t, NewTunnel(h), nas, network, edit)
}

// startOn starts tn (made with NewTunnel(a *fakeHost)).
func startOn(t *testing.T, tn *Tunnel, nas *fakenas.NAS, network string, edit func(*engine.Config, *options)) *rig {
	t.Helper()
	return startHooks(t, tn, nas, network, edit, testHooks{})
}

// startHooks is startOn with hooks (roots: always the NAS's).
func startHooks(t *testing.T, tn *Tunnel, nas *fakenas.NAS, network string, edit func(*engine.Config, *options), hooks testHooks) *rig {
	t.Helper()
	h := tn.host.(*fakeHost)
	cfg := nas.Config(t)
	opt := options{LogLevel: engine.LevelDebug}
	if edit != nil {
		edit(&cfg, &opt)
	}
	nw, err := parseNetwork(network, tunnelPrefix(cfg))
	if err != nil {
		t.Fatal(err)
	}
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(cfg.ClientAddress)}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	hooks.roots = nas.RootCAs()
	if err := tn.startWithTUN(cfg, opt, dev, nw, hooks); err != nil {
		t.Fatal(err) // a failed launch closed dev itself
	}
	t.Cleanup(tn.Stop)
	return &rig{tn: tn, h: h, nas: nas, net: tnet}
}

// get fetches the NAS's page over the tunnel.
func (r *rig) get() (string, error) {
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DialContext: r.net.DialContext, DisableKeepAlives: true}}
	resp, err := hc.Get("http://" + fakenas.NASAddress + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestStateEstablishingThenReady(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	start(t, nas, h, away, nil)
	s := h.waitStatus(t, 10*time.Second, "ready", ready)
	ss, _ := h.snapshot()
	if ss[0].State != StateEstablishing || ss[0].Problem != ProblemStarting {
		t.Fatalf("first status %+v, want establishing / STARTING", ss[0])
	}
	if s.Path == "" || s.LastHandshakeMs <= 0 || s.FirstHandshakeAfterMs <= 0 || s.Problem != "" || s.Network != NetworkWifi {
		t.Fatalf("ready status %+v", s)
	}
	time.Sleep(time.Second)
	if n := h.count(KindFirstHandshake); n != 1 {
		t.Fatalf("%d first_handshake events, want 1", n)
	}
}

func TestRepairRequiredOnConnect401(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true, ConnectStatus: 401, ConnectCode: "CLIENT_INVALID"})
	h := newHost()
	r := start(t, nas, h, away, nil)
	h.waitEvent(t, 10*time.Second, KindStopped)
	_, es := h.snapshot()
	var kinds []string
	for _, e := range es {
		kinds = append(kinds, e.Kind)
	}
	if len(es) < 2 {
		t.Fatalf("events %v", kinds)
	}
	rr, st := es[len(es)-2], es[len(es)-1]
	if rr.Kind != KindRepairRequired || rr.Code != CodeClientInvalid || !rr.Fatal || st.Kind != KindStopped || st.Code != CodeRepairRequired {
		t.Fatalf("events %+v", es)
	}
	if s := r.tn.Status(); s.State != StateStopped {
		t.Fatalf("after: %+v", s)
	}
}

func TestRepairRequiredOnRelayStatus1(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true, RelayStatus: 1})
	h := newHost()
	start(t, nas, h, away, nil)
	st := h.waitEvent(t, 10*time.Second, KindStopped)
	_, es := h.snapshot()
	rr := es[len(es)-2]
	if rr.Kind != KindRepairRequired || rr.Code != CodeRelayStatus1 || !rr.Fatal || st.Code != CodeRepairRequired {
		t.Fatalf("events %+v", es)
	}
}

func TestRelayUnavailableReportedOnce(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true, RelayStatus: 2})
	h := newHost()
	r := start(t, nas, h, away, nil)
	end := time.Now().Add(20 * time.Second)
	for {
		s := r.tn.Status()
		if nas.RelayAccepts() >= 3 && s.Relay == RelayUnavailable {
			if s.Problem != ProblemRelayUnavailable || s.State != StateEstablishing {
				t.Fatalf("status %+v", s)
			}
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not three status-2 answers: %d, %+v", nas.RelayAccepts(), s)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if n := h.count(KindRelayUnavailable); n != 1 {
		t.Fatalf("%d relay_unavailable events, want 1", n)
	}
	if e := h.waitEvent(t, time.Second, KindRelayUnavailable); e.Code != CodeRelayStatus2 {
		t.Fatalf("event %+v", e)
	}
	nas.SetRelayStatus(0)
	s := h.waitStatus(t, 20*time.Second, "ready on the relay", ready)
	if s.Path != PathRelay {
		t.Fatalf("ready on %+v", s)
	}
}

func TestNetworkChangedBackToEstablishing(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	r := start(t, nas, h, away, nil)
	h.waitStatus(t, 10*time.Second, "ready", ready)
	time.Sleep(1500 * time.Millisecond) // the start's round and relay dial are over
	ss, _ := h.snapshot()
	from := len(ss)
	t0 := time.Now()
	if err := r.tn.NetworkChanged(`{"kind":"cellular","addresses":[{"addr":"198.51.100.7/24","iface":"rmnet0"}]}`); err != nil {
		t.Fatal(err)
	}
	h.waitFor(t, 3*time.Second, "establishing, then ready", func(ss []Status, _ []Event) bool {
		seen := false
		for _, s := range ss[from:] {
			if s.State == StateEstablishing {
				seen = true
			}
			if seen && s.State == StateReady {
				return true
			}
		}
		return false
	})
	if d := time.Since(t0); d > 3*time.Second {
		t.Fatalf("took %s", d)
	}
	if s := r.tn.Status(); s.Network != NetworkCellular {
		t.Fatalf("network %q", s.Network)
	}
}

func TestNetworkNoneStopsAttempts(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	r := start(t, nas, h, away, nil)
	h.waitStatus(t, 10*time.Second, "ready", ready)
	time.Sleep(1500 * time.Millisecond) // the start's round and relay dial are over
	connects, accepts := nas.Connects(), nas.RelayAccepts()
	if err := r.tn.NetworkChanged(`{"kind":"none","addresses":[]}`); err != nil {
		t.Fatal(err)
	}
	h.waitStatus(t, 3*time.Second, "NO_NETWORK", func(s Status) bool {
		return s.State == StateEstablishing && s.Problem == ProblemNoNetwork && s.Network == NetworkNone
	})
	time.Sleep(10 * time.Second)
	if c, a := nas.Connects(), nas.RelayAccepts(); c != connects || a != accepts {
		t.Fatalf("without a network: connect %d -> %d, relay %d -> %d", connects, c, accepts, a)
	}
	if s := r.tn.Status(); s.Problem != ProblemNoNetwork || s.State != StateEstablishing {
		t.Fatalf("status %+v", s)
	}
	if err := r.tn.NetworkChanged(away); err != nil {
		t.Fatal(err)
	}
	h.waitStatus(t, 5*time.Second, "ready again", ready)
}

// Review Focus 2: both ways to the NAS gone for 30 s, then back; nobody
// says the network changed.
func TestRecoverAfterSilence(t *testing.T) {
	if testing.Short() {
		t.Skip("45 s")
	}
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	start(t, nas, h, away, func(c *engine.Config, _ *options) {
		c.Endpoints = []string{"127.0.0.1:1"} // pairing's endpoint does not answer: the round finds stun
	})
	h.waitStatus(t, 15*time.Second, "ready on stun", func(s Status) bool { return ready(s) && s.Path == PathSTUN })
	t0 := time.Now()
	nas.BlockUDP(true)
	nas.BlockRelay(true)
	h.waitStatus(t, 30*time.Second, "the silence noticed", func(s Status) bool { return s.State == StateEstablishing })
	time.Sleep(time.Until(t0.Add(30 * time.Second)))
	nas.BlockUDP(false)
	nas.BlockRelay(false)
	h.waitStatus(t, 10*time.Second, "ready again", ready)
}

// Review Focus 3.
func TestCallsOutsideRun(t *testing.T) {
	h := newHost()
	tn := NewTunnel(h)
	for i := 0; i < 2; i++ {
		if err := tn.NetworkChanged(away); err != nil {
			t.Fatal(err)
		}
		if s := tn.Status(); s.State != StateStopped {
			t.Fatalf("not started: %+v", s)
		}
		tn.Stop()
	}
	time.Sleep(200 * time.Millisecond)
	if ss, es := h.snapshot(); len(ss)+len(es) != 0 {
		t.Fatalf("not started, yet %v %v", ss, es)
	}

	nas := fakenas.Start(t, fakenas.Options{})
	r := start(t, nas, h, away, nil)
	h.waitStatus(t, 10*time.Second, "ready", ready)
	r.tn.Stop()
	r.tn.Stop()
	h.waitEvent(t, 5*time.Second, KindStopped)
	for i := 0; i < 2; i++ {
		if err := r.tn.NetworkChanged(away); err != nil {
			t.Fatal(err)
		}
		if s := r.tn.Status(); s.State != StateStopped {
			t.Fatalf("stopped: %+v", s)
		}
		r.tn.Stop()
	}
	time.Sleep(300 * time.Millisecond)
	if n := h.count(KindStopped); n != 1 {
		t.Fatalf("%d stopped events", n)
	}
	if err := r.tn.NetworkChanged(`{"kind":`); err == nil || !strings.HasPrefix(err.Error(), ErrorBadNetwork+": ") {
		t.Fatalf("bad JSON after stop: %v", err)
	}
}

// Design §3.8: Stop from a callback returns at once.
func TestStopFromCallback(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true, ConnectStatus: 401, ConnectCode: "TOKEN_INVALID"})
	h := newHost()
	took := make(chan time.Duration, 1)
	tn := NewTunnel(h)
	h.onEvent = func(e *Event) {
		if e.Kind == KindRepairRequired {
			t0 := time.Now()
			tn.Stop()
			took <- time.Since(t0)
		}
	}
	startOn(t, tn, nas, away, nil)
	if d := <-took; d > time.Second {
		t.Fatalf("Stop in OnEvent took %s", d)
	}
	if e := h.waitEvent(t, 5*time.Second, KindStopped); e.Code != CodeRepairRequired {
		t.Fatalf("stopped %+v", e)
	}

	nas2 := fakenas.Start(t, fakenas.Options{})
	h2 := newHost()
	took2 := make(chan time.Duration, 1)
	tn2 := NewTunnel(h2)
	var once sync.Once
	h2.onStatus = func(s *Status) {
		if s.State == StateReady {
			once.Do(func() {
				t0 := time.Now()
				tn2.Stop()
				took2 <- time.Since(t0)
			})
		}
	}
	startOn(t, tn2, nas2, away, nil)
	select {
	case d := <-took2:
		if d > time.Second {
			t.Fatalf("Stop in OnStatus took %s", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("never ready")
	}
	if e := h2.waitEvent(t, 5*time.Second, KindStopped); e.Code != CodeHostStop {
		t.Fatalf("stopped %+v", e)
	}
}

func TestStartTwiceAlreadyStarted(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	r := start(t, nas, h, away, nil)
	config := encode(t, exampleConfig(t))
	if err := r.tn.Start(config, -1, away); err == nil || !strings.HasPrefix(err.Error(), ErrorAlreadyStarted+": ") {
		t.Fatalf("second Start: %v", err)
	}
	other := NewTunnel(newHost())
	if err := other.Start(config, -1, away); err == nil || !strings.HasPrefix(err.Error(), ErrorAlreadyStarted+": ") {
		t.Fatalf("another Tunnel while one runs: %v", err)
	}
	r.tn.Stop()
	if err := other.Start(config, -1, away); err == nil || !strings.HasPrefix(err.Error(), ErrorBadTUN+": ") {
		t.Fatalf("after Stop the next one may start (and its descriptor is bad): %v", err)
	}
	// A Start that failed started nothing: it may be tried again.
	if err := other.Start(config, -1, away); err == nil || !strings.HasPrefix(err.Error(), ErrorBadTUN+": ") {
		t.Fatalf("again: %v", err)
	}
}

// Review Focus 4.
func TestStartStopCyclesNoLeak(t *testing.T) {
	if testing.Short() {
		t.Skip("50 cycles")
	}
	nas := fakenas.Start(t, fakenas.Options{})
	cycle := func() {
		h := newHost()
		r := start(t, nas, h, away, nil)
		h.waitStatus(t, 10*time.Second, "ready", ready)
		r.tn.Stop()
		h.waitEvent(t, 5*time.Second, KindStopped)
	}
	cycle() // the first one starts what stays (the HTTP server's, the runtime's)
	goroutines, fds := settle(t, 0, 0)
	for i := 0; i < 50; i++ {
		cycle()
	}
	g, f := settle(t, goroutines+5, fds+2)
	if g > goroutines+5 || f > fds+2 {
		t.Fatalf("goroutines %d -> %d, descriptors %d -> %d", goroutines, g, fds, f)
	}
}

// settle waits up to 5 s for the goroutines and descriptors to come down to
// at most g and f (0: just count, after a moment).
func settle(t *testing.T, g, f int) (int, int) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for {
		time.Sleep(200 * time.Millisecond)
		ng, nf := runtime.NumGoroutine(), countFDs(t)
		if g == 0 || (ng <= g && nf <= f) || time.Now().After(end) {
			return ng, nf
		}
	}
}

func countFDs(t *testing.T) int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc/self/fd")
	}
	return len(ents)
}

func TestAppBytesExcludeKeepalive(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{Keepalive: 1})
	h := newHost()
	r := start(t, nas, h, away, func(_ *engine.Config, o *options) { o.PathMode = PathModeDirect })
	h.waitStatus(t, 10*time.Second, "ready", ready)
	time.Sleep(1500 * time.Millisecond)
	a := r.tn.Status()
	time.Sleep(5 * time.Second)
	b := r.tn.Status()
	if b.AppRxBytes != a.AppRxBytes || b.AppTxBytes != a.AppTxBytes {
		t.Fatalf("idle, yet app bytes %d/%d -> %d/%d", a.AppRxBytes, a.AppTxBytes, b.AppRxBytes, b.AppTxBytes)
	}
	if b.RxBytes <= a.RxBytes || b.TxBytes <= a.TxBytes {
		t.Fatalf("keepalives, yet WireGuard bytes %d/%d -> %d/%d", a.RxBytes, a.TxBytes, b.RxBytes, b.TxBytes)
	}
	if body, err := r.get(); err != nil || body != "nas ok" {
		t.Fatalf("GET: %q %v", body, err)
	}
	if c := r.tn.Status(); c.AppRxBytes <= b.AppRxBytes || c.AppTxBytes <= b.AppTxBytes {
		t.Fatalf("after a GET app bytes %d/%d -> %d/%d", b.AppRxBytes, b.AppTxBytes, c.AppRxBytes, c.AppTxBytes)
	}
}

func TestPathModeRelayAndDirect(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	r := start(t, nas, h, away, func(_ *engine.Config, o *options) { o.PathMode = PathModeRelay })
	h.waitStatus(t, 10*time.Second, "ready", ready)
	if body, err := r.get(); err != nil || body != "nas ok" {
		t.Fatalf("GET: %q %v", body, err)
	}
	time.Sleep(2 * time.Second)
	ss, _ := h.snapshot()
	for _, s := range ss {
		if s.Path != "" && s.Path != PathRelay {
			t.Fatalf("path_mode relay, yet %+v", s)
		}
	}
	r.tn.Stop()

	nas2 := fakenas.Start(t, fakenas.Options{})
	h2 := newHost()
	start(t, nas2, h2, away, func(_ *engine.Config, o *options) { o.PathMode = PathModeDirect })
	h2.waitStatus(t, 10*time.Second, "ready", ready)
	time.Sleep(2 * time.Second)
	if n := nas2.RelayAccepts(); n != 0 {
		t.Fatalf("path_mode direct, yet %d relay connections", n)
	}
}
