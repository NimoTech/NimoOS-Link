package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// connect answers 401: the device is gone. Run says so once, as a fatal
// repair_required, and ends with the code.
func TestRunStopsOnConnect401(t *testing.T) {
	r := newRig(t, "direct", false)
	r.remote.setConnect(http.StatusUnauthorized, "CLIENT_INVALID")
	_, done := r.start()
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end on connect's 401")
	}
	var re *RepairError
	if !errors.As(err, &re) || re.Code != "CLIENT_INVALID" || !errors.Is(err, ErrDeviceRemoved) {
		t.Fatalf("Run returned %v (%#v)", err, re)
	}
	evs := r.rec.eventList()
	if len(evs) != 1 || evs[0].Kind != KindRepairRequired || evs[0].Code != "CLIENT_INVALID" || !evs[0].Fatal ||
		evs[0].Message != ErrDeviceRemoved.Error() || evs[0].At.IsZero() {
		t.Fatalf("events %+v", evs)
	}
}

// The relay fallback answers status 1: the same, with RELAY_STATUS_1.
func TestRunStopsOnRelayStatus1(t *testing.T) {
	r := newRig(t, "relay", true)
	r.remote.setRelayStatus(1)
	_, done := r.start()
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end on the relay's status 1")
	}
	var re *RepairError
	if !errors.As(err, &re) || re.Code != "RELAY_STATUS_1" {
		t.Fatalf("Run returned %v", err)
	}
	if evs := r.rec.eventList(); len(evs) != 1 || evs[0].Kind != KindRepairRequired || evs[0].Code != "RELAY_STATUS_1" || !evs[0].Fatal {
		t.Fatalf("events %+v", evs)
	}
}

// A path that answered the checks is taken and reported.
func TestRunReportsPath(t *testing.T) {
	r := newRig(t, "direct", false)
	e, _ := r.start()
	want := Path{Type: "stun", Endpoint: r.remote.nas.String()}
	eventually(t, 5*time.Second, "the stun path is reported", func() bool {
		for _, s := range r.rec.stateList() {
			if s.Path == want && !s.Since.IsZero() {
				return true
			}
		}
		return false
	})
	if e.Snapshot().Path != want {
		t.Fatalf("snapshot %+v", e.Snapshot())
	}
	cfgs := r.wg.configs()
	if len(cfgs) == 0 || !strings.Contains(cfgs[len(cfgs)-1], "endpoint="+want.Endpoint) {
		t.Fatalf("WireGuard was not pointed at the path: %q", cfgs)
	}
}

// settled: the first round found the path, and Run waits for the next.
func settled(t *testing.T, r *rig, e *Engine) {
	t.Helper()
	eventually(t, 5*time.Second, "a path", func() bool { return e.Snapshot().Path.Type == "stun" })
	if n := r.remote.connects(); n != 1 {
		t.Fatalf("%d connect requests in the first round", n)
	}
}

// A network change starts a round at once instead of after the 5 s check.
func TestNetworkChangedStartsRoundAtOnce(t *testing.T) {
	r := newRig(t, "direct", false)
	r.shake = true
	e, _ := r.start()
	settled(t, r, e)
	time.Sleep(300 * time.Millisecond) // well inside the 5 s wait
	before := r.remote.connects()
	at := time.Now()
	e.NetworkChanged()
	eventually(t, 200*time.Millisecond, "a connect request", func() bool { return r.remote.connects() > before })
	t.Logf("connect %s after NetworkChanged", time.Since(at).Round(time.Millisecond))
}

// It also has WireGuard open its UDP socket again.
func TestNetworkChangedRebinds(t *testing.T) {
	r := newRig(t, "direct", false)
	r.shake = true
	e, _ := r.start()
	settled(t, r, e)
	if n := r.wg.bindCount(); n != 0 {
		t.Fatalf("%d rebinds before any change", n)
	}
	e.NetworkChanged()
	eventually(t, time.Second, "a rebind", func() bool { return r.wg.bindCount() == 1 })
}

// On the relay, a network change dials a new fallback connection at once
// and closes the old one: it went over the old network (design §4.2).
func TestNetworkChangedRedialsRelay(t *testing.T) {
	r := newRig(t, "relay", true)
	r.shake = true
	e, _ := r.start()
	eventually(t, 5*time.Second, "on the relay", func() bool {
		return e.Snapshot().Path.Type == "relay" && len(r.remote.relayConns()) == 1
	})
	if s := e.Snapshot(); s.Relay != RelayOpen || s.Path.Endpoint != "127.0.0.1" {
		t.Fatalf("snapshot %+v", s)
	}
	since := e.Snapshot().Since
	e.NetworkChanged()
	eventually(t, time.Second, "a second fallback connection", func() bool { return len(r.remote.relayConns()) == 2 })
	old := r.remote.relayConns()[0]
	eventually(t, time.Second, "the old connection closed", old.isClosed)
	eventually(t, time.Second, "the tunnel on the new one", func() bool {
		s := e.Snapshot()
		return s.Path.Type == "relay" && s.Since.After(since) && s.Relay == RelayOpen
	})
	if r.remote.relayConns()[1].isClosed() {
		t.Fatal("the new connection was closed")
	}
}

// A burst of network notifications (several a second when the phone moves
// between networks) is one round, not one connect each (Review Focus 1).
func TestNetworkChangedBurstCoalesced(t *testing.T) {
	r := newRig(t, "direct", false)
	r.shake = true
	e, _ := r.start()
	settled(t, r, e)
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	for i := 0; i < 20; i++ {
		e.NetworkChanged()
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(3*time.Second - time.Since(start))
	if n := r.remote.connectsSince(start); n < 1 || n > 2 {
		t.Fatalf("%d connect requests for one burst, want 1 or 2", n)
	}
	if n := r.wg.bindCount(); n < 1 || n > 2 {
		t.Fatalf("%d rebinds for one burst", n)
	}
}

// What the command line prints comes from these events: their messages are
// its lines, word for word.
func TestRunEventsCarryTheCommandLinesLines(t *testing.T) {
	t.Run("another NAS key", func(t *testing.T) {
		r := newRig(t, "direct", false)
		_, other, _ := NewKeyPair()
		r.remote.mu.Lock()
		r.remote.pub = other
		r.remote.mu.Unlock()
		r.start()
		eventually(t, 5*time.Second, "nas_key_changed", func() bool { return len(r.rec.eventList()) > 0 })
		ev := r.rec.eventList()[0]
		want := "no direct path yet (" + ErrNASKeyChanged.Error() + "); trying again in 10s"
		if ev.Kind != KindNASKeyChanged || ev.Code != "NAS_KEY_CHANGED" || ev.Fatal || ev.Message != want {
			t.Fatalf("%+v", ev)
		}
	})
	t.Run("older NAS", func(t *testing.T) {
		r := newRig(t, "direct", false)
		r.remote.setConnect(http.StatusNotFound, "")
		r.start()
		eventually(t, 5*time.Second, "connect_unsupported", func() bool { return len(r.rec.eventList()) > 0 })
		ev := r.rec.eventList()[0]
		if ev.Kind != KindConnectUnsupported || ev.Code != "CONNECT_UNSUPPORTED" || ev.Message != ErrNoConnect.Error() {
			t.Fatalf("%+v", ev)
		}
	})
	t.Run("no relay on this NAS", func(t *testing.T) {
		r := newRig(t, "", false)
		r.remote.setConnect(http.StatusServiceUnavailable, "BUSY")
		// the State already says so when the event comes
		var mu sync.Mutex
		relayAtEvent := "?"
		inner := r.hooks.OnEvent
		r.hooks.OnEvent = func(ev Event) {
			if ev.Kind == KindRelayUnsupported {
				st := r.rec.stateList()
				mu.Lock()
				relayAtEvent = ""
				if len(st) > 0 {
					relayAtEvent = st[len(st)-1].Relay
				}
				mu.Unlock()
			}
			inner(ev)
		}
		e, _ := r.start()
		eventually(t, 5*time.Second, "relay_unsupported", func() bool { return len(r.rec.eventList()) > 0 })
		ev := r.rec.eventList()[0]
		if ev.Kind != KindRelayUnsupported || ev.Code != "RELAY_UNSUPPORTED" || ev.Message != errFallbackUnsupported.Error() {
			t.Fatalf("%+v", ev)
		}
		if s := e.Snapshot(); s.Relay != RelayUnsupported {
			t.Fatalf("snapshot %+v", s)
		}
		mu.Lock()
		if relayAtEvent != RelayUnsupported {
			t.Errorf("State.Relay %q when relay_unsupported came", relayAtEvent)
		}
		mu.Unlock()
		eventually(t, 2*time.Second, "the retry line", func() bool {
			r.rec.mu.Lock()
			defer r.rec.mu.Unlock()
			return len(r.rec.logs) > 0
		})
		r.rec.mu.Lock()
		line := r.rec.logs[0]
		r.rec.mu.Unlock()
		if line != "no direct path yet (connect: the NAS answered HTTP 503 BUSY); trying again in 10s" {
			t.Fatalf("log %q", line)
		}
	})
}

// A round still waiting on the old network — connect not answered, or checks
// that hear nothing — is not waited for: a network change starts its own
// round at once, and the one it cut short is no failure.
func TestNetworkChangedInterruptsARound(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stall func(*fakeRemote)
		after string // the path the new round finds; "" none
	}{
		{"connect", func(f *fakeRemote) { f.holdConnects(1) }, "stun"},
		{"checks", func(f *fakeRemote) { f.silenceChecks() }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, "direct", false)
			r.shake = true
			tc.stall(r.remote)
			e, _ := r.start()
			eventually(t, 2*time.Second, "the first connect", func() bool { return r.remote.connects() == 1 })
			time.Sleep(300 * time.Millisecond) // the round is stuck now
			at := time.Now()
			e.NetworkChanged()
			eventually(t, 500*time.Millisecond, "the new round's connect", func() bool { return r.remote.connects() == 2 })
			t.Logf("connect %s after NetworkChanged", time.Since(at).Round(time.Millisecond))
			if tc.after != "" {
				eventually(t, 3*time.Second, "a path", func() bool { return e.Snapshot().Path.Type == tc.after })
				r.rec.mu.Lock()
				defer r.rec.mu.Unlock()
				if len(r.rec.logs) != 0 {
					t.Fatalf("the round cut short was reported: %q", r.rec.logs)
				}
			}
		})
	}
}

// Also a fallback dial still waiting for the NAS's status frame (after TLS):
// the new round dials again at once.
func TestNetworkChangedInterruptsARelayDial(t *testing.T) {
	r := newRig(t, "relay", true)
	r.remote.holdRelays(1)
	e, _ := r.start()
	eventually(t, 2*time.Second, "the first relay dial", func() bool { return r.remote.relayDialCount() == 1 })
	time.Sleep(300 * time.Millisecond) // it waits for its status now
	at := time.Now()
	e.NetworkChanged()
	eventually(t, time.Second, "a new relay dial", func() bool { return r.remote.relayDialCount() == 2 })
	t.Logf("dialed again %s after NetworkChanged", time.Since(at).Round(time.Millisecond))
	eventually(t, 2*time.Second, "the relay", func() bool { return e.Snapshot().Relay == RelayOpen })
}

// Away from home (no address of this machine shares a network with
// pairing's endpoint) nothing waits: the relay is dialed and the first round
// runs at once, side by side — a slow relay does not hold up connect, nor a
// slow connect the relay.
func TestStartAwayDialsRelayAtOnce(t *testing.T) {
	r := newRig(t, "", true)
	r.opt.Endpoint = "198.51.100.1:51820"
	r.remote.slowRelay(500 * time.Millisecond)
	r.remote.holdConnects(1)
	e, _ := r.start()
	eventually(t, 100*time.Millisecond, "a relay dial and a connect request", func() bool {
		return r.remote.relayDialCount() >= 1 && r.remote.connects() >= 1
	})
	eventually(t, 2*time.Second, "the relay", func() bool { return e.Snapshot().Path.Type == "relay" })
}

// Maybe at home, pairing's endpoint gets one second: a handshake within it,
// and the relay is never dialed; none, and the relay and connect start then.
func TestStartMaybeHomeWaitsOneSecond(t *testing.T) {
	t.Run("handshake", func(t *testing.T) {
		r := newRig(t, "", true)
		r.opt.Endpoint = "192.0.2.1:51820"
		r.start()
		time.Sleep(300 * time.Millisecond)
		r.wg.setHandshake(time.Now())
		time.Sleep(1500 * time.Millisecond)
		if n := r.remote.relayDialCount(); n != 0 {
			t.Fatalf("%d relay dials at home", n)
		}
	})
	t.Run("no handshake", func(t *testing.T) {
		r := newRig(t, "", true)
		r.opt.Endpoint = "192.0.2.1:51820"
		at := time.Now()
		r.start()
		eventually(t, 2*time.Second, "a relay dial and a connect request", func() bool {
			return r.remote.relayDialCount() >= 1 && r.remote.connects() >= 1
		})
		if d := time.Since(at); d < 900*time.Millisecond || d > 1300*time.Millisecond {
			t.Fatalf("relay and connect after %s, want 0.9–1.3 s", d.Round(time.Millisecond))
		}
	})
}

// A network change during that second does not cut it short: the round
// comes after it.
func TestNetworkChangedKeepsTheGrace(t *testing.T) {
	r := newRig(t, "direct", false)
	r.opt.Endpoint = "192.0.2.1:51820"
	at := time.Now()
	e, _ := r.start()
	time.Sleep(300 * time.Millisecond)
	e.NetworkChanged()
	eventually(t, 2*time.Second, "the round after the grace", func() bool { return r.remote.connects() >= 1 })
	if d := time.Since(at); d < 900*time.Millisecond {
		t.Fatalf("connect after %s, inside the grace", d.Round(time.Millisecond))
	}
}

// lateWriter notes trace lines written after Run returned. The relay
// goroutine's last line takes 100 ms to write.
type lateWriter struct {
	mu       sync.Mutex
	returned bool
	late     []string
}

func (w *lateWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "connection closed") {
		time.Sleep(100 * time.Millisecond)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.returned {
		w.late = append(w.late, string(p))
	}
	return len(p), nil
}

// When Run returns — ctx ended, or the device was removed while on the relay
// (ctx goes on then) — nothing it started is left: the relay connection's
// goroutine has ended, and Trace gets no more lines.
func TestRunLeavesNothingRunning(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    string
		removed bool
	}{
		{"stopped", "relay", false},
		{"removed", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, tc.mode, true)
			w := &lateWriter{}
			r.opt.Trace = w
			if tc.removed {
				r.remote.setConnect(http.StatusUnauthorized, "CLIENT_INVALID")
			}
			e, done := r.start()
			if !tc.removed {
				eventually(t, 5*time.Second, "the relay", func() bool { return e.Snapshot().Relay == RelayOpen })
				r.stop()
			}
			select {
			case err := <-done:
				if tc.removed != errors.Is(err, ErrDeviceRemoved) {
					t.Fatalf("Run: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Run did not end")
			}
			w.mu.Lock()
			w.returned = true
			w.mu.Unlock()
			if len(r.remote.relayConns()) == 0 {
				t.Fatal("the relay was never opened")
			}
			time.Sleep(300 * time.Millisecond)
			w.mu.Lock()
			defer w.mu.Unlock()
			if len(w.late) != 0 {
				t.Fatalf("traced after Run returned: %q", w.late)
			}
			buf := make([]byte, 1<<20)
			if st := string(buf[:runtime.Stack(buf, true)]); strings.Contains(st, "engine.(*Engine).Run.func") {
				t.Fatal("a goroutine of Run's is still there")
			}
		})
	}
}

// The system's resolver too gives up the STUN server's name when a network
// change cuts the round short.
func TestNetworkChangedInterruptsTheLookup(t *testing.T) {
	var dials atomic.Int32
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		dials.Add(1)
		<-ctx.Done() // the old network's DNS server does not answer
		return nil, ctx.Err()
	}}
	t.Cleanup(func() { net.DefaultResolver = old }) // after the rig's cleanup: registered first
	r := newRig(t, "direct", false)
	r.cfg.STUNServer = "stun.nimolink.test:3478"
	r.hooks.Resolve = nil
	e, _ := r.start()
	eventually(t, 2*time.Second, "the lookup", func() bool { return dials.Load() > 0 })
	time.Sleep(300 * time.Millisecond)
	e.NetworkChanged()
	eventually(t, 500*time.Millisecond, "the new round", func() bool { return r.wg.bindCount() == 1 })
}

// exclusiveWriter notes two Writes at the same time.
type exclusiveWriter struct{ busy, overlap atomic.Bool }

func (w *exclusiveWriter) Write(p []byte) (int, error) {
	if !w.busy.CompareAndSwap(false, true) {
		w.overlap.Store(true)
		return len(p), nil
	}
	time.Sleep(2 * time.Millisecond)
	w.busy.Store(false)
	return len(p), nil
}

// Trace may be any io.Writer: the engine never writes to it from two
// goroutines at once (here: an old relay connection's end, and the dial of
// its successor).
func TestTraceWritesOneAtATime(t *testing.T) {
	r := newRig(t, "relay", true)
	w := &exclusiveWriter{}
	r.opt.Trace = w
	e, _ := r.start()
	eventually(t, 5*time.Second, "the relay", func() bool { return e.Snapshot().Relay == RelayOpen })
	for i := 0; i < 3; i++ {
		e.NetworkChanged()
		eventually(t, 3*time.Second, "a new relay connection", func() bool { return len(r.remote.relayConns()) == i+2 })
		eventually(t, 3*time.Second, "the relay", func() bool { return e.Snapshot().Relay == RelayOpen })
	}
	if w.overlap.Load() {
		t.Fatal("two writes to Trace at once")
	}
}

// Every switch adds the NAS as a new peer (removed, and added again with
// the same key and the new endpoint): WireGuard shakes hands at once.
func TestSwitchUsesFreshPeer(t *testing.T) {
	r := newRig(t, "direct", false)
	r.opt.Endpoint = "198.51.100.1:51820"
	e, _ := r.start()
	eventually(t, 3*time.Second, "a path", func() bool { return e.Snapshot().Path.Type == "stun" })
	cfgs := r.wg.configs()
	last := cfgs[len(cfgs)-1]
	pub, _ := HexKey(r.cfg.NASPublicKey)
	want := "public_key=" + pub + "\nremove=true\npublic_key=" + pub + "\nendpoint=" + e.Snapshot().Path.Endpoint + "\n"
	if !strings.Contains(last, want) {
		t.Fatalf("switch config %q, want it to hold %q", last, want)
	}
}

// Ready means a handshake on the path since it was chosen.
func TestReadyOnlyAfterHandshakeOnNewPath(t *testing.T) {
	r := newRig(t, "direct", false)
	r.opt.Endpoint = "198.51.100.1:51820"
	e, _ := r.start()
	eventually(t, 3*time.Second, "a path", func() bool { return e.Snapshot().Path.Type == "stun" })
	r.wg.setHandshake(e.Snapshot().Since.Add(-time.Second)) // before the switch: does not count
	time.Sleep(1500 * time.Millisecond)
	if e.Snapshot().Ready {
		t.Fatal("ready without a handshake on the new path")
	}
	r.wg.setHandshake(time.Now())
	eventually(t, 2*time.Second, "ready", func() bool { return e.Snapshot().Ready })
}

// After a network change the current path answering this round's check is
// enough: ready again, without a switch or a new peer.
func TestReadyAfterRecheckWithoutSwitch(t *testing.T) {
	r := newRig(t, "direct", false)
	r.shake = true
	e, _ := r.start()
	eventually(t, 3*time.Second, "ready on a path", func() bool { s := e.Snapshot(); return s.Path.Type == "stun" && s.Ready })
	before := len(r.wg.configs())
	path := e.Snapshot().Path
	r.rec.mu.Lock()
	r.rec.states = nil
	r.rec.mu.Unlock()
	e.NetworkChanged()
	eventually(t, 3*time.Second, "not ready, then ready again", func() bool {
		st := r.rec.stateList()
		for i, s := range st {
			if !s.Ready {
				return len(st) > i+1 && st[len(st)-1].Ready
			}
		}
		return false
	})
	if e.Snapshot().Path != path {
		t.Fatalf("switched to %+v", e.Snapshot().Path)
	}
	for _, c := range r.wg.configs()[before:] {
		if strings.Contains(c, "remove=true") {
			t.Fatalf("a new peer after the recheck: %q", c)
		}
	}
}

// first_handshake comes once in a Run, however often the path changes.
func TestFirstHandshakeEventOnce(t *testing.T) {
	r := newRig(t, "", true)
	r.shake = true
	r.opt.Endpoint = "198.51.100.1:51820"
	r.remote.slowConnect(300 * time.Millisecond) // the relay first, then the direct path
	e, _ := r.start()
	eventually(t, 3*time.Second, "the relay, then a direct path", func() bool {
		sawRelay := false
		for _, s := range r.rec.stateList() {
			sawRelay = sawRelay || s.Path.Type == "relay"
		}
		return sawRelay && e.Snapshot().Path.Type == "stun"
	})
	time.Sleep(1500 * time.Millisecond)
	var firsts []Event
	for _, ev := range r.rec.eventList() {
		if ev.Kind == KindFirstHandshake {
			firsts = append(firsts, ev)
		}
	}
	if len(firsts) != 1 || firsts[0].Elapsed <= 0 {
		t.Fatalf("first_handshake events: %+v", firsts)
	}
}

// The 5 s comparison of addresses finding a change does what NetworkChanged
// does: WireGuard opens its socket again, and on the relay a new
// connection is dialed.
func TestAddrChangeSameAsNetworkChanged(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		r := newRig(t, "direct", false)
		r.shake = true
		e, _ := r.start()
		eventually(t, 3*time.Second, "a path", func() bool { return e.Snapshot().Path.Type == "stun" })
		r.setAddrs(netip.MustParsePrefix("198.51.100.20/24"))
		eventually(t, 7*time.Second, "a rebind", func() bool { return r.wg.bindCount() == 1 })
	})
	t.Run("relay", func(t *testing.T) {
		r := newRig(t, "relay", true)
		e, _ := r.start()
		eventually(t, 3*time.Second, "the relay", func() bool { return e.Snapshot().Relay == RelayOpen })
		r.setAddrs(netip.MustParsePrefix("198.51.100.20/24"))
		eventually(t, 7*time.Second, "a new relay connection", func() bool { return len(r.remote.relayConns()) == 2 })
		if !r.remote.relayConns()[0].isClosed() {
			eventually(t, time.Second, "the old one closed", func() bool { return r.remote.relayConns()[0].isClosed() })
		}
		if r.wg.bindCount() != 1 {
			t.Fatalf("%d rebinds", r.wg.bindCount())
		}
	})
}

// Readiness does not wait for a round: on the relay its handshake makes the
// tunnel ready within about a second while connect is still out — at the
// start, and after a network change.
func TestReadyOnTheRelayWhileARoundRuns(t *testing.T) {
	readyOnRelay := func(e *Engine, after time.Time) func() bool {
		return func() bool {
			s := e.Snapshot()
			return s.Ready && s.Path.Type == "relay" && s.Since.After(after)
		}
	}
	t.Run("start", func(t *testing.T) {
		r := newRig(t, "", true)
		r.shake = true
		r.opt.Endpoint = "198.51.100.1:51820"
		r.remote.holdConnects(1)
		at := time.Now()
		e, _ := r.start()
		eventually(t, 2500*time.Millisecond, "ready on the relay", readyOnRelay(e, at))
		eventually(t, time.Second, "first_handshake", func() bool {
			for _, ev := range r.rec.eventList() {
				if ev.Kind == KindFirstHandshake {
					return true
				}
			}
			return false
		})
	})
	t.Run("network change", func(t *testing.T) {
		r := newRig(t, "", true)
		r.shake = true
		r.opt.Endpoint = "198.51.100.1:51820"
		r.remote.setConnect(http.StatusServiceUnavailable, "busy") // no direct path: the relay stays
		e, _ := r.start()
		eventually(t, 3*time.Second, "ready on the relay", readyOnRelay(e, time.Time{}))
		r.remote.holdConnects(1)
		at := time.Now()
		e.NetworkChanged()
		eventually(t, 2500*time.Millisecond, "ready on a new relay connection", readyOnRelay(e, at))
	})
}

// A relay connection lost while a round runs stops readiness at once, not
// when the round ends.
func TestRelayLostWhileARoundRuns(t *testing.T) {
	r := newRig(t, "", true)
	r.shake = true
	r.opt.Endpoint = "198.51.100.1:51820"
	r.remote.setConnect(http.StatusServiceUnavailable, "busy") // no direct path: the relay stays
	e, _ := r.start()
	eventually(t, 3*time.Second, "ready on the relay", func() bool { s := e.Snapshot(); return s.Ready && s.Path.Type == "relay" })
	r.remote.holdConnects(1) // the round after the change stays out
	at := time.Now()
	e.NetworkChanged()
	eventually(t, 3*time.Second, "ready on a new relay connection", func() bool {
		s := e.Snapshot()
		return s.Ready && s.Path.Type == "relay" && s.Since.After(at) && len(r.remote.relayConns()) == 2
	})
	r.remote.relayConns()[1].drop()
	eventually(t, 2*time.Second, "not ready, the relay failed", func() bool {
		s := e.Snapshot()
		return !s.Ready && s.Relay == RelayFailed
	})
}

// A relay connection that ends after the tunnel moved to a direct path (a
// NAS may close it then) is no failure: the relay shows unused, and the
// tunnel stays ready.
func TestRelayEndedAfterLeavingIt(t *testing.T) {
	r := newRig(t, "", true)
	r.shake = true
	r.opt.Endpoint = "198.51.100.1:51820"
	r.remote.slowConnect(1500 * time.Millisecond) // ready on the relay first, then a direct path
	e, _ := r.start()
	eventually(t, 5*time.Second, "ready on a direct path, the relay kept", func() bool {
		s := e.Snapshot()
		return s.Ready && s.Path.Type == "stun" && s.Relay == RelayOpen
	})
	r.remote.relayConns()[0].drop()
	eventually(t, 2*time.Second, "the relay unused", func() bool { return e.Snapshot().Relay == RelayNone })
	if s := e.Snapshot(); !s.Ready || s.Path.Type != "stun" {
		t.Fatalf("after the relay ended: %+v", s)
	}
	for _, s := range r.rec.stateList() {
		if s.Relay == RelayFailed {
			t.Fatalf("%+v: the relay ended, it did not fail", s)
		}
	}
}

// A path is announced not ready: readiness comes from its own handshake,
// never from the path before it.
func TestNewPathAnnouncedNotReady(t *testing.T) {
	r := newRig(t, "", true)
	r.shake = true
	r.opt.Endpoint = "198.51.100.1:51820"
	r.remote.slowConnect(1500 * time.Millisecond) // ready on the relay first, then a direct path
	e, _ := r.start()
	eventually(t, 5*time.Second, "ready on the relay, then a direct path", func() bool {
		readyOnRelay := false
		for _, s := range r.rec.stateList() {
			readyOnRelay = readyOnRelay || (s.Ready && s.Path.Type == "relay")
		}
		return readyOnRelay && e.Snapshot().Path.Type == "stun"
	})
	var prev State
	for _, s := range r.rec.stateList() {
		if (s.Path != prev.Path || !s.Since.Equal(prev.Since)) && s.Ready {
			t.Fatalf("%+v announced ready", s)
		}
		prev = s
	}
}
