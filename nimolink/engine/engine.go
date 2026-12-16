package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
)

// WireGuard is the device the engine drives; *device.Device is one.
type WireGuard interface {
	IpcGet() (string, error)
	IpcSet(string) error
	BindUpdate() error
}

// Options say how the engine runs.
type Options struct {
	// Mode: "" finds the best path; "direct" never uses the relay, "relay"
	// only the relay (both for testing).
	Mode string
	// Endpoint is where WireGuard was pointed before Run: pairing's
	// endpoint. "" when nowhere.
	Endpoint string
	// HomeGrace is how long Endpoint may take to shake hands before the
	// relay is dialed, when this machine may be at home (MaybeHome); away
	// from home nothing waits. 0: one second.
	HomeGrace time.Duration
	// Trace, when set, gets every request, answer and check (credentials
	// hidden).
	Trace io.Writer
	// RootCAs the NAS's certificate must chain to (connect and the relay
	// fallback). nil: the system's.
	RootCAs *x509.CertPool
	// UserAgent for connect's requests; "": Go's.
	UserAgent string
}

// Hooks are what the host does for the engine. Any of them may be nil.
// OnState, OnEvent and Log are called one at a time, from Run's goroutine.
type Hooks struct {
	// Dial opens connect's and the relay fallback's connections; nil is a
	// plain net.Dialer.
	Dial DialFunc
	// Resolve looks up the STUN server's name; nil is the system's resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// LocalAddrs gives this machine's addresses: candidates for the NAS, and
	// compared every 5 s to notice a new network. nil reads the network
	// interfaces.
	LocalAddrs func() []netip.Prefix
	// OnState is told every change of the State.
	OnState func(State)
	// OnEvent is told every Event.
	OnEvent func(Event)
	// Log gets lines meant for people. LevelInfo and above are what the
	// command line prints.
	Log func(Level, string)
}

// Engine finds and keeps the path to the NAS for one WireGuard device.
type Engine struct {
	cfg   Config
	wg    WireGuard
	bind  *direct.Bind
	agent *direct.Agent
	opt   Options
	h     Hooks
	api   *API
	trace io.Writer    // Options.Trace, one write at a time; nil: none
	skip  netip.Prefix // the tunnel's own network: never a candidate
	nets  chan struct{}

	mu          sync.Mutex
	state       State
	netGen      uint64             // NetworkChanged calls so far
	cancelRound context.CancelFunc // ends the current round's network work
	offline     bool               // SetOffline
	// Since the tunnel last stopped being ready: what happened then (a
	// Problem*), what the last round said, what the last fallback dial said
	// (problemFor).
	whyNot, whyDirect, whyRelay string
}

// lockedWriter writes one Write at a time: the engine traces from more than
// one goroutine.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// networkChangedGap: network changes closer together than this make one
// round (the systems report a move between networks several times a second).
const networkChangedGap = time.Second

// addrCheckEvery: how often Run compares this machine's addresses.
const addrCheckEvery = 5 * time.Second

// New prepares an engine for a device configured with UAPIConfig and up,
// whose Bind is bind (agent speaks STUN on it). It changes nothing until Run.
func New(cfg Config, wg WireGuard, bind *direct.Bind, agent *direct.Agent, opt Options, h Hooks) (*Engine, error) {
	switch opt.Mode {
	case "", "direct", "relay":
	default:
		return nil, fmt.Errorf("unknown path mode %q", opt.Mode)
	}
	if err := ValidatePairing(cfg); err != nil {
		return nil, err
	}
	e := &Engine{cfg: cfg, wg: wg, bind: bind, agent: agent, opt: opt, h: h, nets: make(chan struct{}, 1)}
	if e.h.OnState == nil {
		e.h.OnState = func(State) {}
	}
	if e.h.OnEvent == nil {
		e.h.OnEvent = func(Event) {}
	}
	if e.h.Log == nil {
		e.h.Log = func(Level, string) {}
	}
	if opt.Trace != nil {
		e.trace = &lockedWriter{w: opt.Trace}
	}
	// The client refuses redirects: the device credential never follows one.
	e.api = &API{Base: strings.TrimRight(cfg.RemoteURL, "/"), HTTP: httpClient(h.Dial, opt.RootCAs), Trace: e.trace, UserAgent: opt.UserAgent}
	if _, subnet, err := net.ParseCIDR(cfg.Subnet); err == nil {
		e.skip, _ = netip.ParsePrefix(subnet.String())
	}
	if opt.Endpoint != "" {
		e.state.Path = Path{Type: "endpoint", Endpoint: opt.Endpoint}
	}
	e.whyNot = ProblemStarting
	e.state.Problem = ProblemStarting
	return e, nil
}

// httpClient is NewHTTPClient, dialing with dial and trusting roots.
func httpClient(dial DialFunc, roots *x509.CertPool) *http.Client {
	c := NewHTTPClient()
	if dial == nil && roots == nil {
		return c
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	if dial != nil {
		// The host's dial is how a connection leaves (protected, its
		// names): no proxy may take it elsewhere.
		t.DialContext = dial
		t.Proxy = nil
	}
	if roots != nil {
		t.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	c.Transport = t
	return c
}

// Snapshot returns the current State.
func (e *Engine) Snapshot() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

// NetworkChanged says the host moved to another network (or its addresses
// changed). It does not wait: the engine has WireGuard open its socket again,
// dials a new fallback connection when on the relay, and starts a round at
// once (design §4.2); a round still waiting on the old network is cut short.
// Changes less than a second apart make one more round, not one each. During
// the start's HomeGrace for pairing's endpoint, the round comes after it.
func (e *Engine) NetworkChanged() {
	e.mu.Lock()
	e.netGen++
	if e.cancelRound != nil {
		e.cancelRound()
	}
	e.mu.Unlock()
	select {
	case e.nets <- struct{}{}:
	default:
	}
}

// SetOffline says whether the host has no network at all (design §4.2:
// kind none). Offline, the engine dials nothing and asks connect nothing,
// and the tunnel is not ready (Problem NO_NETWORK), until SetOffline(false).
// Follow it with NetworkChanged.
func (e *Engine) SetOffline(offline bool) {
	e.mu.Lock()
	e.offline = offline
	e.mu.Unlock()
}

func (e *Engine) isOffline() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.offline
}

func (e *Engine) networkChanges() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.netGen
}

// roundCtx is the context of one round's network work (connect, the checks,
// a fallback dial), which NetworkChanged cancels. seen: the changes Run has
// already made a round for; when there are more, the context is cancelled
// from the start: their round comes first.
func (e *Engine) roundCtx(ctx context.Context, seen uint64) (context.Context, context.CancelFunc) {
	rctx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.netGen != seen {
		cancel()
	}
	e.cancelRound = cancel
	return rctx, cancel
}

func (e *Engine) path() Path { return e.Snapshot().Path }

// setPath records that the tunnel was put on p at at (taken before WireGuard
// was told: a handshake from then on is one on p). A new path is not ready
// until its own handshake says so.
func (e *Engine) setPath(p Path, at time.Time) {
	e.mu.Lock()
	e.state.Path, e.state.Since, e.state.Ready = p, at, false
	e.state.Problem = e.problemLocked()
	s := e.state
	e.mu.Unlock()
	e.h.OnState(s)
}

func (e *Engine) update(f func(*State)) {
	e.mu.Lock()
	before := e.state
	f(&e.state)
	e.state.Problem = e.problemLocked()
	s := e.state
	e.mu.Unlock()
	if s != before {
		e.h.OnState(s)
	}
}

func (e *Engine) setReady(ready bool) { e.update(func(s *State) { s.Ready = ready }) }
func (e *Engine) setRelay(r string)   { e.update(func(s *State) { s.Relay = r }) }

// problemLocked is State.Problem now (e.mu held).
func (e *Engine) problemLocked() string {
	switch {
	case e.state.Ready:
		return ""
	case e.offline:
		return ProblemNoNetwork
	}
	if p := problemFor(e.whyDirect, e.whyRelay, e.cfg.RemoteURL == ""); p != "" {
		return p
	}
	return e.whyNot
}

// notReady: the tunnel stops being ready because of why (a network change,
// a dead path); what rounds and dials said before no longer counts.
func (e *Engine) notReady(why string) {
	e.update(func(*State) { e.whyNot, e.whyDirect, e.whyRelay = why, "", "" })
}

// directSaid and relaySaid take what a round and a fallback dial said.
func (e *Engine) directSaid(err error) { e.update(func(*State) { e.whyDirect = directWhy(err) }) }
func (e *Engine) relaySaid(err error)  { e.update(func(*State) { e.whyRelay = relayWhy(err) }) }

func (e *Engine) event(ev Event) {
	ev.At = time.Now()
	ev.Path = e.path()
	e.h.OnEvent(ev)
}

func (e *Engine) tracef(format string, args ...interface{}) {
	if e.trace != nil {
		fmt.Fprintf(e.trace, format, args...)
	}
}

// repair reports that the device must be paired again; Run returns the
// result.
func (e *Engine) repair(err error) error {
	var re *RepairError
	if !errors.As(err, &re) {
		re = &RepairError{Code: "CLIENT_INVALID"}
	}
	e.event(Event{Kind: KindRepairRequired, Code: re.Code, Message: err.Error(), Fatal: true})
	return re
}

func (e *Engine) dialFallback(ctx context.Context) (*FallbackConn, error) {
	return DialFallback(ctx, e.cfg, e.h.Dial, e.opt.RootCAs, e.trace)
}

// Run finds the best path and keeps it until ctx ends: at once, then every
// five minutes, when this machine's addresses change (checked every 5 s) or
// NetworkChanged says so, and when the current path is dead (PathDead,
// looked at every second). An address change found by the check does what
// NetworkChanged does.
//
// Every switch adds the NAS to WireGuard as a new peer (FreshPeerConfig),
// which shakes hands at once. State.Ready: the current path has had a
// handshake since it was chosen — or, after a network change, it answered
// that round's checks — and is not dead. The first handshake of a Run is
// the first_handshake event.
//
// At the start, when this machine may be at home (MaybeHome), pairing's
// endpoint gets HomeGrace to shake hands; otherwise, or without that
// handshake, the relay is dialed and the first round runs side by side.
//
// When the current path does not answer, it moves the tunnel onto the relay
// fallback first (usable in about a second) and keeps looking for a direct
// path; one that answers replaces the relay, whose connection is closed 30 s
// later. Mode "relay" uses only the relay, "direct" never.
//
// Run returns nil when ctx ends, and a *RepairError when the NAS no longer
// accepts this device (after a repair_required event): nothing is retried
// then. Either way nothing of it is left running. Call it once.
func (e *Engine) Run(ctx context.Context) error {
	// Run's own context ends what Run started, also when it returns by
	// itself; bg is those goroutines, waited for before Run returns.
	ctx, end := context.WithCancel(ctx)
	var bg sync.WaitGroup
	defer func() { end(); bg.Wait(); e.api.HTTP.CloseIdleConnections() }()
	c, mode := e.cfg, e.opt.Mode
	started := time.Now()
	backoff := 10 * time.Second
	next := time.Now()
	lastAddrs := e.addrSnapshot()
	wasAlive := false
	// Readiness: a handshake from readyFrom on (the switch, or the last
	// network change) confirms the path; so does its answer after a
	// network change.
	var readyFrom time.Time
	confirmed, saidFirst := false, false
	var rxBytes int64    // WireGuard's rx_bytes when last looked at
	var lastRx time.Time // when they last changed
	switched := func(at time.Time) { readyFrom, confirmed = at, false }
	// The start (design §4.1): when this machine may be at home, pairing's
	// endpoint gets HomeGrace to shake hands — at home it does, and there
	// the relay is not wanted. Away from home nothing waits.
	if e.path().Endpoint != "" && mode != "relay" && e.maybeHome() {
		e.awaitHandshake(ctx, e.homeGrace())
		if ctx.Err() != nil {
			return nil
		}
	}

	var rs relayState
	ended := make(chan *FallbackConn)
	saidUnsupported, saidUnavailable := false, false
	var stop error // why Run ends, once something said it must (nil: ctx ended)
	defer func() {
		if rs.conn != nil {
			rs.conn.Close()
		}
	}()
	useRelay := func(fc *FallbackConn) {
		e.bind.SetRelay(fc)
		get, _ := e.wg.IpcGet()
		at := time.Now()
		if err := e.wg.IpcSet(FreshPeerConfig(c, direct.RelayEndpoint.String(), AllowedIPs(get))); err != nil {
			e.bind.SetRelay(nil)
			return
		}
		rs.left = time.Time{}
		switched(at)
		e.setPath(Path{Type: "relay", Endpoint: fc.host}, at)
	}
	// observe looks at WireGuard (every second): packets in, a handshake
	// that confirms the path, the first handshake. It sets State.Ready and
	// says whether the path is alive (not PathDead).
	observe := func(now time.Time) bool {
		get, err := e.wg.IpcGet()
		if err != nil {
			get = ""
		}
		st := ParseStatus(get)
		if st.Rx != rxBytes { // a new peer starts again from 0: also news
			rxBytes, lastRx = st.Rx, now
		}
		hs := st.LastHandshake
		if !hs.IsZero() && !hs.Before(readyFrom) {
			confirmed = true
		}
		if !hs.IsZero() && !saidFirst {
			saidFirst = true
			took := max(hs.Sub(started), 0)
			e.event(Event{Kind: KindFirstHandshake, Message: fmt.Sprintf("first handshake after %s", took.Round(time.Millisecond)), Elapsed: took})
		}
		s := e.Snapshot()
		// A path just chosen gets its time to shake hands and send.
		alive := !PathDead(s.Path, now, later(hs, s.Since), later(lastRx, s.Since), c.Keepalive)
		if s.Path.Type == "relay" && rs.conn == nil {
			alive = false // the connection under it is gone
		}
		e.setReady(confirmed && alive && !e.isOffline())
		return alive
	}
	// lost: the Run of fallback connection fc ended.
	lost := func(fc *FallbackConn) {
		fc.Close()
		if fc != rs.conn {
			return // one no longer ours
		}
		e.bind.SetRelay(nil)
		onRelay := e.path().Type == "relay"
		e.setRelay(rs.lost(time.Now(), fc.opened, onRelay))
		if onRelay {
			e.notReady(ProblemPathLost)
		}
	}
	// busy runs f (a dial or a round, which may take seconds) on its own
	// goroutine and keeps observe's pace until it returns: readiness,
	// first_handshake and a lost relay connection do not wait for it. f
	// touches none of Run's state.
	busy := func(f func()) {
		done := make(chan struct{})
		bg.Add(1)
		go func() {
			defer bg.Done()
			defer close(done)
			f()
		}()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				observe(time.Now())
			case fc := <-ended:
				lost(fc)
				observe(time.Now())
			}
		}
	}
	var adopt func(context.Context, time.Time, *FallbackConn, error) bool
	// toRelay puts the tunnel on the relay: the connection kept from before,
	// or a new one when one is due, dialed within the round's rctx. false:
	// Run must end.
	toRelay := func(rctx context.Context, now time.Time) bool {
		if rs.conn != nil {
			useRelay(rs.conn)
			return true
		}
		if !relayDue(now, rs, false) || rctx.Err() != nil || e.isOffline() {
			return true
		}
		e.setRelay(RelayConnecting)
		var fc *FallbackConn
		var err error
		busy(func() { fc, err = e.dialFallback(rctx) })
		return adopt(rctx, now, fc, err)
	}
	// adopt takes the result of a dial made within dctx: the tunnel moves
	// onto a new connection, a failure waits as relayState says. false: Run
	// must end.
	adopt = func(dctx context.Context, now time.Time, fc *FallbackConn, err error) bool {
		switch {
		case ctx.Err() != nil:
			if fc != nil {
				fc.Close()
			}
			return true
		case dctx.Err() != nil:
			// A network change cut the dial short: no failure, the next
			// round dials again (perhaps it went over the old network).
			if fc != nil {
				fc.Close()
			}
			e.setRelay(RelayNone)
			return true
		case errors.Is(err, ErrDeviceRemoved):
			stop = e.repair(err)
			return false
		}
		e.relaySaid(err)
		switch {
		case errors.Is(err, errFallbackUnsupported):
			rs.next = now.Add(relayUnsupportedWait)
			e.setRelay(RelayUnsupported)
			if !saidUnsupported {
				e.event(Event{Kind: KindRelayUnsupported, Code: "RELAY_UNSUPPORTED", Message: err.Error()})
				saidUnsupported = true
			}
		case err != nil:
			rs.failed(time.Now())
			e.tracef("fallback: %v; next try in %s\n", err, rs.next.Sub(time.Now()).Round(time.Second))
			if errors.Is(err, errFallbackUnavailable) {
				e.setRelay(RelayUnavailable)
				// Once for a spell of failures (design §3.6).
				if !saidUnavailable {
					e.event(Event{Kind: KindRelayUnavailable, Code: "RELAY_STATUS_2", Message: err.Error()})
					saidUnavailable = true
				}
			} else {
				e.setRelay(RelayFailed)
			}
		default:
			saidUnavailable = false
			rs.conn = fc
			e.setRelay(RelayOpen)
			bg.Add(1)
			go func() {
				defer bg.Done()
				err := fc.Run(e.bind)
				e.tracef("fallback: connection closed (%v)\n", err)
				select {
				case ended <- fc:
				case <-ctx.Done():
				}
			}()
			useRelay(fc)
		}
		return true
	}

	// onRound takes the result of a round that checked roundCur (and, after
	// a network change, asked whether it still answers): it switches to a
	// better path, says when the next round is due, and moves onto the relay
	// when the old path is gone. alive: the tunnel's path answered when the
	// round began. false: Run must end, with stop (nil: ctx ended).
	onRound := func(rctx context.Context, roundCur Path, changed, alive bool, found Path, curAnswered bool, err error) bool {
		// After a network change the old path answering nothing in this
		// round means it is gone: use the relay until a direct one answers.
		curGone := changed && roundCur.Endpoint != "" && roundCur.Type != "relay" && !curAnswered &&
			(err == nil || errors.Is(err, errNoAnswer))
		if ctx.Err() == nil && rctx.Err() == nil && !errors.Is(err, ErrDeviceRemoved) {
			e.directSaid(err)
		}
		switch {
		case ctx.Err() != nil:
			return false
		case rctx.Err() != nil:
			// A network change cut it short: no failure; its own round
			// comes next.
			curGone = false
		case errors.Is(err, ErrDeviceRemoved):
			stop = e.repair(err) // nothing to retry
			return false
		case errors.Is(err, ErrNoConnect):
			e.event(Event{Kind: KindConnectUnsupported, Code: "CONNECT_UNSUPPORTED", Message: err.Error()})
			next = time.Now().Add(time.Hour) // an older NAS: stay on pairing's endpoint
		case err != nil:
			line := fmt.Sprintf("no direct path yet (%v); trying again in %s", err, backoff)
			if errors.Is(err, ErrNASKeyChanged) {
				e.event(Event{Kind: KindNASKeyChanged, Code: "NAS_KEY_CHANGED", Message: line})
			} else {
				e.h.Log(LevelInfo, line)
			}
			next = time.Now().Add(backoff)
			if backoff *= 2; backoff > 5*time.Minute {
				backoff = 5 * time.Minute
			}
		default:
			backoff = 10 * time.Second
			next = time.Now().Add(5 * time.Minute)
			cur := e.path() // at the start the relay may have come meanwhile
			if ShouldSwitch(cur, AliveForSwitch(alive, changed, curAnswered), found) {
				if cur.Type == "relay" {
					// First: late relayed packets must not pull WireGuard back.
					e.bind.SetRelay(nil)
				}
				get, _ := e.wg.IpcGet()
				at := time.Now()
				if err := e.wg.IpcSet(FreshPeerConfig(c, found.Endpoint, AllowedIPs(get))); err != nil {
					if cur.Type == "relay" && rs.conn != nil {
						e.bind.SetRelay(rs.conn) // stay where we were
					}
				} else {
					if cur.Type == "relay" {
						rs.left = time.Now()
					}
					switched(at)
					e.setPath(found, at)
					curGone = false
				}
			}
		}
		// After a network change the path that answered and stays is ready
		// again on that answer (design §4.3).
		if changed && curAnswered && rctx.Err() == nil && e.path() == roundCur {
			confirmed = true
		}
		if curGone && mode != "direct" && !toRelay(rctx, time.Now()) {
			return false
		}
		return true
	}

	// together dials the relay and runs the first round side by side (the
	// start, design §4.1): the relay is usable in about a second whatever
	// the round finds, and a direct path the round finds replaces it — or,
	// found first, makes it unneeded. false: Run must end.
	together := func() bool {
		rctx, endRound := e.roundCtx(ctx, 0)
		defer endRound()
		cur := e.path()
		type dialed struct {
			fc  *FallbackConn
			err error
		}
		type rounded struct {
			found    Path
			answered bool
			err      error
		}
		dials, rounds := make(chan dialed, 1), make(chan rounded, 1)
		defer func() { // Run ends with the dial still out: close what it brings
			if dials != nil {
				ch := dials
				bg.Add(1)
				go func() {
					defer bg.Done()
					if d := <-ch; d.fc != nil {
						d.fc.Close()
					}
				}()
			}
		}()
		e.setRelay(RelayConnecting)
		bg.Add(2)
		go func() {
			defer bg.Done()
			fc, err := e.dialFallback(rctx)
			dials <- dialed{fc, err}
		}()
		go func() {
			defer bg.Done()
			found, answered, err := e.findPath(rctx, cur, false)
			rounds <- rounded{found, answered, err}
		}()
		directOK := false // the round found a path that answers
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for dials != nil || rounds != nil {
			select {
			case <-tick.C:
				observe(time.Now())
			case fc := <-ended:
				lost(fc)
				observe(time.Now())
			case d := <-dials:
				dials = nil
				if d.err == nil && directOK {
					d.fc.Close()
					e.relaySaid(nil)
					e.setRelay(RelayNone)
					continue
				}
				if !adopt(rctx, time.Now(), d.fc, d.err) {
					return false
				}
			case r := <-rounds:
				rounds = nil
				directOK = r.err == nil && rctx.Err() == nil
				if !onRound(rctx, cur, false, false, r.found, r.answered, r.err) {
					return false
				}
			}
		}
		return true
	}
	if mode == "" && !e.isOffline() && !handshakeFresh(e.wg, time.Minute) && !together() {
		return stop
	}

	var seen uint64 // the network changes a round was made for
	var lastNetRound time.Time
	lastCompare := time.Now() // the last look at this machine's addresses
	recheck := false          // a network change waits for its round
	// netChange: what a network change does, told or found (design §4.2).
	netChange := func(now time.Time) {
		e.rebind(&rs)
		readyFrom, confirmed = now, false // ready again on a new handshake or the path's answer
		recheck = true
		e.notReady(ProblemStarting)
	}
	for {
		now := time.Now()
		netRound := false
		if n := e.networkChanges(); n != seen && now.Sub(lastNetRound) >= networkChangedGap {
			seen, netRound, lastNetRound = n, true, now
			netChange(now)
		}
		if netRound || now.Sub(lastCompare) >= addrCheckEvery {
			lastCompare = now
			if addrs := e.addrSnapshot(); addrs != lastAddrs {
				lastAddrs = addrs
				if !netRound {
					netChange(now)
				}
			}
		}
		rctx, endRound := e.roundCtx(ctx, seen)
		cur := e.path()
		onRelay := cur.Type == "relay"
		alive := observe(now)
		died := wasAlive && !alive
		wasAlive = alive
		if died {
			e.notReady(ProblemPathLost)
		}

		// Already on a live relay connection: nothing more to do here (the
		// handshake may still be on its way).
		onLiveRelay := onRelay && rs.conn != nil
		if mode != "direct" && ((!alive && !onLiveRelay) || (mode == "relay" && !onRelay)) {
			if !toRelay(rctx, now) {
				return stop
			}
		}

		if mode != "relay" && rctx.Err() == nil && !e.isOffline() && AttemptDue(time.Now(), next, died, recheck) {
			changed := recheck
			recheck = false
			cur = e.path()
			var found Path
			var curAnswered bool
			var err error
			busy(func() { found, curAnswered, err = e.findPath(rctx, cur, changed) })
			if !onRound(rctx, cur, changed, alive, found, curAnswered, err) {
				return stop
			}
			observe(time.Now()) // readiness at once, not a second later
		}
		endRound()

		// A relayed packet WireGuard took in before the switch can still
		// make it roam back to the relay endpoint: point it at the path again.
		if p := e.path(); p.Type != "" && p.Type != "relay" && peerEndpoint(e.wg) == direct.RelayEndpoint.String() {
			_ = e.wg.IpcSet(EndpointConfig(c, p.Endpoint))
		}

		if relayCloseDue(time.Now(), rs, e.path().Type == "relay") {
			rs.conn.Close() // its Run ends; ended then names a connection no longer ours
			rs.conn = nil
			e.setRelay(RelayNone)
		}

		wait := time.Second // observe's pace
		if e.path().Type == "relay" && rs.conn == nil {
			if d := time.Until(rs.next); d < wait {
				wait = max(d, 100*time.Millisecond)
			}
		}
		if e.networkChanges() != seen {
			wait = min(wait, max(time.Until(lastNetRound.Add(networkChangedGap)), 0))
		}
		select {
		case <-ctx.Done():
			return nil
		case fc := <-ended:
			lost(fc)
		case <-e.nets: // the loop's top makes its round
		case <-time.After(wait):
		}
	}
}

func (e *Engine) homeGrace() time.Duration {
	if e.opt.HomeGrace > 0 {
		return e.opt.HomeGrace
	}
	return time.Second
}

// maybeHome: does a network of this machine hold pairing's endpoint?
func (e *Engine) maybeHome() bool {
	host := ""
	if u, err := url.Parse(e.cfg.NAS); err == nil {
		host = u.Hostname()
	}
	eps := append(append([]string(nil), e.cfg.Endpoints...), e.opt.Endpoint)
	return MaybeHome(e.localPrefixes(), eps, host)
}

// awaitHandshake waits up to d for WireGuard to shake hands.
func (e *Engine) awaitHandshake(ctx context.Context, d time.Duration) bool {
	end := time.Now().Add(d)
	for {
		if handshakeFresh(e.wg, time.Minute) {
			return true
		}
		left := time.Until(end)
		if left <= 0 {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(min(left, 50*time.Millisecond)):
		}
	}
}

// localPrefixes are this machine's addresses with their networks: the
// LocalAddrs hook's, or the network interfaces'.
func (e *Engine) localPrefixes() []netip.Prefix {
	if e.h.LocalAddrs != nil {
		return e.h.LocalAddrs()
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ones, bits := ipn.Mask.Size()
		ip = ip.Unmap()
		if ip.BitLen() != bits {
			continue
		}
		out = append(out, netip.PrefixFrom(ip, ones))
	}
	return out
}

// rebind is the start of a round after a network change: WireGuard opens
// its socket again, and on the relay the connection, which went over the old
// network, is dropped so that the round dials a new one at once. (The NAS
// closes the old one when the new one presents the same credential.)
func (e *Engine) rebind(rs *relayState) {
	if err := e.wg.BindUpdate(); err != nil {
		e.h.Log(LevelWarn, "cannot reopen the tunnel's socket: "+err.Error())
	}
	if e.path().Type != "relay" {
		return
	}
	if rs.conn != nil {
		old := rs.conn
		rs.conn = nil
		e.bind.SetRelay(nil)
		old.Close()
	}
	if e.Snapshot().Relay != RelayUnsupported {
		rs.next, rs.backoff = time.Time{}, 0
	}
}

// errNoAnswer: connect worked, but none of the NAS's addresses answered.
var errNoAnswer = errors.New("no address answered")

// findPath runs connect and the checks. With recheck it also asks whether
// cur still answers in this session (after a network change), also when no
// new address answered.
func (e *Engine) findPath(ctx context.Context, cur Path, recheck bool) (Path, bool, error) {
	var cands []direct.Candidate
	port := listenPort(e.wg)
	if e.h.LocalAddrs == nil {
		cands = direct.SystemCandidates(port, e.skip)
	} else {
		cands = direct.LocalCandidates(e.h.LocalAddrs(), port, e.skip)
	}
	if srv := STUNServerFor(e.cfg); srv != "" {
		if ap, err := e.resolveUDP4(ctx, srv); err == nil {
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			if refl, err := e.agent.Reflexive(rctx, ap); err == nil {
				cands = append(cands, direct.Candidate{Type: "stun", Addr: refl.String()})
			}
			cancel()
		}
	}
	res, key, err := OpenSession(ctx, e.api, e.cfg, cands)
	if err != nil {
		return Path{}, false, err
	}
	e.agent.SetSession(res.Session, key)
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	won, checkErr := e.agent.Check(cctx, res.Candidates, res.Session, key)
	e.tracef("checks: offered %v, NAS %v -> %+v %v\n", cands, res.Candidates, won, checkErr)
	answered := false
	if recheck && cur.Endpoint != "" && cur.Type != "relay" {
		if checkErr == nil && cur.Endpoint == won.Addr {
			answered = true
		} else {
			rctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			_, err := e.agent.Check(rctx, []direct.Candidate{{Type: cur.Type, Addr: cur.Endpoint}}, res.Session, key)
			cancel()
			answered = err == nil
		}
	}
	if checkErr != nil {
		return Path{}, answered, fmt.Errorf("%w: %v", errNoAnswer, checkErr)
	}
	return Path{Type: won.Type, Endpoint: won.Addr}, answered, nil
}

// resolveUDP4 finds the IPv4 address of a host:port, through the Resolve
// hook when there is one, else the system's resolver; it gives up when ctx
// ends.
func (e *Engine) resolveUDP4(ctx context.Context, hostport string) (netip.AddrPort, error) {
	resolve := e.h.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		}
	}
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		n, lerr := net.DefaultResolver.LookupPort(ctx, "udp", p) // a service name, as ResolveUDPAddr took
		if lerr != nil {
			return netip.AddrPort{}, fmt.Errorf("%q: bad port", hostport)
		}
		port = uint64(n)
	}
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else if addrs, err = resolve(ctx, host); err != nil {
		return netip.AddrPort{}, err
	}
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() {
			return netip.AddrPortFrom(a, uint16(port)), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("%s has no IPv4 address", host)
}

// addrSnapshot sums up this machine's addresses, to notice a change.
func (e *Engine) addrSnapshot() string {
	var out []string
	if e.h.LocalAddrs == nil {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return ""
		}
		for _, a := range addrs {
			out = append(out, a.String())
		}
	} else {
		for _, p := range e.h.LocalAddrs() {
			out = append(out, p.String())
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func listenPort(wg WireGuard) uint16 {
	get, err := wg.IpcGet()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(get, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			p, _ := strconv.Atoi(v)
			return uint16(p)
		}
	}
	return 0
}

func peerEndpoint(wg WireGuard) string {
	get, err := wg.IpcGet()
	if err != nil {
		return ""
	}
	return ParseStatus(get).Endpoint
}

// later is the later of a and b.
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func handshakeFresh(wg WireGuard, d time.Duration) bool {
	get, err := wg.IpcGet()
	if err != nil {
		return false
	}
	hs := ParseStatus(get).LastHandshake
	return !hs.IsZero() && time.Since(hs) < d
}
