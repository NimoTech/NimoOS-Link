package nimolink

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

// One Tunnel runs at a time in a process (design §3.8).
var (
	runningMu sync.Mutex
	running   *Tunnel
)

// Tunnel is one run of the tunnel: Start it once; to connect again, make a
// new one (design §3.8).
type Tunnel struct {
	host Host

	mu         sync.Mutex
	started    bool            // Start under way or done (a failed Start clears it)
	stopping   bool            // Stop was called
	ctx        context.Context // the run's; Stop cancels it
	cancel     context.CancelFunc
	done       chan struct{} // closed once everything is closed
	cause      string        // why it ended by itself: CodeTUNFailed, CodeProtectFailed
	d          *dispatcher
	eng        *engine.Engine
	wg         *device.Device
	ctun       *countingTUN
	tunnel     netip.Prefix // the tunnel's own network
	nw         network      // the app's last word on the network
	startAt    time.Time
	runAt      time.Time     // when the engine's Run began
	firstAfter time.Duration // Start to the first handshake; 0: none yet
	state      string        // the last State seen, and since when
	stateSince time.Time
	final      *Status // the last status, once stopped

	pushMu sync.Mutex // one status computed and queued at a time
	pushed Status     // the last one queued, without its counters

	calls hostCalls // Host.Protect and Host.Resolve under way

	epName string        // pairing's endpoint when it is a name (lookupEndpoint)
	epKick chan struct{} // NetworkChanged: look epName up again

	buf     logBuf           // Diagnostics: every line, any level
	level   int              // Host.Log gets lines from this level up
	memTick <-chan time.Time // nil: every memEvery
}

// testHooks are what tests give that the system gives otherwise.
type testHooks struct {
	roots   *x509.CertPool   // the NAS's certificate; nil: the system's roots
	bind    conn.Bind        // WireGuard's sockets; nil: conn.NewDefaultBind()
	memTick <-chan time.Time // memory lines; nil: every memEvery
}

// NewTunnel makes a tunnel that reports to host.
func NewTunnel(host Host) *Tunnel { return &Tunnel{host: host, level: LogInfo} }

// Start brings the tunnel up on the system's tunnel device tunFd (the
// library works on its own copy of the descriptor; the original stays the
// app's). It returns at once; how it goes comes through Host.OnStatus and
// Host.OnEvent. Its error begins with ErrorBadConfig, ErrorBadNetwork,
// ErrorBadTUN, ErrorAlreadyStarted or ErrorProtectFailed; after one,
// nothing runs, and Start may be called again.
func (t *Tunnel) Start(config string, tunFd int, network string) error {
	cfg, opt, err := parseConfig(config)
	if err != nil {
		return err
	}
	nw, err := parseNetwork(network, tunnelPrefix(cfg))
	if err != nil {
		return err
	}
	if err := t.claim(); err != nil {
		return err
	}
	dev, err := openTUN(tunFd, cfg.MTU)
	if err != nil {
		t.unclaim()
		return err
	}
	return t.launch(cfg, opt, dev, nw, testHooks{})
}

// startWithTUN is Start on a tunnel device the test made.
func (t *Tunnel) startWithTUN(cfg engine.Config, opt options, dev tun.Device, nw network, extra testHooks) error {
	if err := t.claim(); err != nil {
		return err
	}
	return t.launch(cfg, opt, dev, nw, extra)
}

// claim makes t the process's running tunnel.
func (t *Tunnel) claim() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.started {
		return fmt.Errorf(ErrorAlreadyStarted + ": this Tunnel was started already; make a new one")
	}
	runningMu.Lock()
	defer runningMu.Unlock()
	if running != nil {
		return fmt.Errorf(ErrorAlreadyStarted + ": another Tunnel is running in this process")
	}
	running = t
	ctx, cancel := context.WithCancel(context.Background())
	t.started, t.stopping, t.ctx, t.cancel, t.done = true, false, ctx, cancel, make(chan struct{})
	return nil
}

// unclaim undoes claim after a failed Start: nothing runs.
func (t *Tunnel) unclaim() {
	t.mu.Lock()
	t.started = false
	t.cancel()
	close(t.done)
	t.mu.Unlock()
	t.release()
}

// release lets another Tunnel start.
func (t *Tunnel) release() {
	runningMu.Lock()
	if running == t {
		running = nil
	}
	runningMu.Unlock()
}

// launch sets up WireGuard on dev and runs the engine. On error everything
// is closed again.
func (t *Tunnel) launch(cfg engine.Config, opt options, dev tun.Device, nw network, extra testHooks) error {
	t.mu.Lock()
	ctx := t.ctx
	t.startAt = time.Now()
	t.tunnel = tunnelPrefix(cfg)
	t.nw = nw
	t.level = int(opt.LogLevel)
	t.memTick = extra.memTick
	t.mu.Unlock()

	fail := func(wg *device.Device, err error) error {
		if wg != nil {
			wg.Close() // closes dev too
		} else {
			dev.Close()
		}
		t.unclaim()
		return err
	}
	// Relay only: WireGuard is not pointed at pairing's endpoint at all.
	endpoint := ""
	if opt.PathMode != PathModeRelay {
		// A name is not looked up here (Start does not wait): without an
		// address, connect finds the way.
		var err error
		if endpoint, _, err = engine.InitialEndpoint(cfg, "", isAddrPort); err != nil {
			return fail(nil, fmt.Errorf(ErrorBadConfig+": %v", err))
		}
	}
	// Only without a remote address can the endpoint be a name (with one,
	// InitialEndpoint keeps IP:port only). It is then the only way to the
	// NAS: the app's resolver looks it up once Start returned
	// (lookupEndpoint); WireGuard starts without an address.
	wgEndpoint, epName := endpoint, ""
	if endpoint != "" && !isAddrPort(endpoint) {
		wgEndpoint, epName = "", endpoint
	}
	uapi, err := engine.UAPIConfig(cfg, wgEndpoint, nil)
	if err != nil {
		return fail(nil, fmt.Errorf(ErrorBadConfig+": %v", err))
	}
	ctun := &countingTUN{Device: dev}
	inner := extra.bind
	if inner == nil {
		inner = conn.NewDefaultBind()
	}
	bind := direct.NewBind(&protectBind{Bind: inner, host: t.host, calls: &t.calls, fail: t.protectFailed})
	agent := direct.NewAgent(bind)
	wg := device.NewDevice(ctun, bind, t.wgLogger())
	// Peers given an endpoint keep it: the engine says where the NAS is.
	wg.DisableSomeRoamingForBrokenMobileSemantics()
	if err := wg.IpcSet(uapi); err != nil {
		return fail(wg, fmt.Errorf(CodeInternal+": configuring WireGuard: %v", err))
	}
	if err := wg.Up(); err != nil {
		if errors.Is(err, errProtect) {
			return fail(wg, err) // nothing was sent
		}
		return fail(wg, fmt.Errorf(CodeInternal+": starting WireGuard: %v", err))
	}
	d := newDispatcher(t.host)
	resolve := hostResolve(t.host, &t.calls)
	eng, err := engine.New(cfg, wg, bind, agent,
		engine.Options{Mode: opt.PathMode, Endpoint: endpoint, RootCAs: extra.roots, UserAgent: userAgent(runtime.GOOS),
			Trace: traceLog{t}},
		engine.Hooks{
			Dial:       protectedDial(t.host, &t.calls, resolve, t.protectFailed),
			Resolve:    resolve,
			LocalAddrs: t.localAddrs,
			OnState:    t.pushStatus,
			OnEvent:    t.onEvent,
			Log:        func(l engine.Level, line string) { t.logf(int(l), line) },
		})
	if err != nil {
		d.close()
		return fail(wg, fmt.Errorf(ErrorBadConfig+": %v", err))
	}
	eng.SetOffline(nw.Kind == NetworkNone)
	t.mu.Lock()
	t.d, t.eng, t.wg, t.ctun = d, eng, wg, ctun
	t.runAt = time.Now()
	t.epName, t.epKick = epName, make(chan struct{}, 1)
	t.mu.Unlock()
	mode := opt.PathMode
	if mode == "" {
		mode = PathModeAuto
	}
	t.logf(LogInfo, fmt.Sprintf("start: nimolink-mobile %s %s/%s, path_mode %s, endpoint %q, network %q %v",
		version, runtime.GOOS, runtime.GOARCH, mode, endpoint, nw.Kind, nw.Prefixes))
	t.warn(nw)
	t.pushStatus(eng.Snapshot())
	go t.run(ctx, eng, wg, cfg, resolve)
	return nil
}

// run is the tunnel's life: the engine, then closing everything.
func (t *Tunnel) run(ctx context.Context, eng *engine.Engine, wg *device.Device, cfg engine.Config, resolve func(context.Context, string) ([]netip.Addr, error)) {
	// wireguard-go closes the device itself when the TUN fails.
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-wg.Wait():
			if ctx.Err() == nil {
				t.fail(CodeTUNFailed)
			}
		case <-ctx.Done():
		}
	}()
	memDone := make(chan struct{})
	go func() {
		defer close(memDone)
		t.mu.Lock()
		tick := t.memTick
		t.mu.Unlock()
		if tick == nil {
			tk := time.NewTicker(memEvery)
			defer tk.Stop()
			tick = tk.C
		}
		memoryLines(ctx, tick, func(line string) { t.logf(LogInfo, line) })
	}()
	epDone := make(chan struct{})
	go func() {
		defer close(epDone)
		t.mu.Lock()
		name, kick := t.epName, t.epKick
		t.mu.Unlock()
		if name != "" {
			t.lookupEndpoint(ctx, wg, cfg, name, resolve, kick)
		}
	}()
	err := eng.Run(ctx)
	t.mu.Lock()
	cancel := t.cancel
	t.mu.Unlock()
	cancel()
	<-memDone
	<-epDone
	last := t.compute(eng.Snapshot())
	wg.Close() // the bind's sockets, the TUN copy
	<-watched

	t.mu.Lock()
	var re *engine.RepairError
	code, msg := CodeInternal, "the tunnel ended by itself"
	switch {
	case errors.As(err, &re):
		code, msg = CodeRepairRequired, "the NAS no longer accepts this device: pair it again"
	case t.cause == CodeTUNFailed:
		code, msg = t.cause, "the tunnel device failed"
	case t.cause == CodeProtectFailed:
		code, msg = t.cause, "the system would not keep the tunnel's sockets out of the VPN"
	case t.cause != "":
		code, msg = t.cause, "the tunnel could not go on"
	case t.stopping:
		code, msg = CodeHostStop, "stopped by the app"
	}
	now := time.Now()
	last.State, last.StateSinceMs = StateStopped, now.UnixMilli()
	last.Path, last.Endpoint, last.Relay, last.Problem = "", "", "", ""
	t.final = last
	t.state, t.stateSince = StateStopped, now
	d, done := t.d, t.done
	t.mu.Unlock()

	t.release()
	t.logf(LogInfo, fmt.Sprintf("stopped: %s: %s (rx %d tx %d, app rx %d tx %d)", code, msg,
		last.RxBytes, last.TxBytes, last.AppRxBytes, last.AppTxBytes))
	st := *last
	d.status(&st)
	d.event(&Event{Kind: KindStopped, Code: code, Message: msg, AtMs: now.UnixMilli()})
	d.close()
	close(done)
}

// endpointRetry: how soon a lookup that failed is tried again.
var endpointRetry = 10 * time.Second // a variable for the tests

// lookupEndpoint gives WireGuard pairing's endpoint when it is a name (no
// remote address): looked up through Host.Resolve, again after each network
// change, and every endpointRetry while the last lookup failed (also when
// an earlier one had succeeded: the old address may be the wrong one now).
// A new address is a new peer, which shakes hands at once (as the engine
// does on a new path).
func (t *Tunnel) lookupEndpoint(ctx context.Context, wg *device.Device, cfg engine.Config, name string,
	resolve func(context.Context, string) ([]netip.Addr, error), kick <-chan struct{}) {
	host, port, err := net.SplitHostPort(name)
	if err != nil {
		t.logf(LogWarn, fmt.Sprintf("endpoint: %q: %v", name, err))
		return
	}
	current := ""
	for {
		addrs, err := resolve(ctx, host)
		ok := false
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			t.logf(LogWarn, fmt.Sprintf("endpoint: cannot look up %s: %v", host, err))
		default:
			ep := net.JoinHostPort(addrs[0].String(), port)
			if ep == current {
				ok = true
				break
			}
			get, _ := wg.IpcGet()
			if err := wg.IpcSet(engine.FreshPeerConfig(cfg, ep, engine.AllowedIPs(get))); err != nil {
				t.logf(LogWarn, fmt.Sprintf("endpoint: %s: %v", ep, err))
				break
			}
			current, ok = ep, true
			t.logf(LogInfo, fmt.Sprintf("endpoint: %s is %s", name, ep))
		}
		var retry <-chan time.Time
		tm := time.NewTimer(endpointRetry)
		if !ok {
			retry = tm.C
		}
		select {
		case <-ctx.Done():
		case <-kick:
		case <-retry:
		}
		tm.Stop()
		if ctx.Err() != nil {
			return
		}
	}
}

// protectFailed: the system refused to protect a socket (it carried
// nothing). Running, the tunnel stops: protect_failed, then stopped
// (design §3.6). At Start, Start says so itself.
func (t *Tunnel) protectFailed(err error) {
	t.mu.Lock()
	d := t.d
	if d == nil || t.final != nil || t.cause != "" {
		t.mu.Unlock()
		return
	}
	t.cause = CodeProtectFailed
	d.event(&Event{Kind: KindProtectFailed, Code: CodeProtectFailed, Message: err.Error(), Fatal: true, AtMs: time.Now().UnixMilli()})
	cancel := t.cancel
	t.mu.Unlock()
	t.logf(LogWarn, "event: protect_failed: "+err.Error())
	cancel()
}

// fail ends the tunnel for cause (it stops by itself).
func (t *Tunnel) fail(cause string) {
	t.mu.Lock()
	if t.cause == "" {
		t.cause = cause
	}
	cancel := t.cancel
	t.mu.Unlock()
	cancel()
}

// NetworkChanged tells the library the default network changed (design
// §4.2): kind "none" stops all attempts until the next call. Only network
// JSON that cannot be read is an error; outside a run it does nothing.
func (t *Tunnel) NetworkChanged(network string) error {
	t.mu.Lock()
	live := t.eng != nil && t.final == nil && !t.stopping
	eng, tunnel := t.eng, t.tunnel
	t.mu.Unlock()
	nw, err := parseNetwork(network, tunnel)
	if err != nil || !live {
		return err
	}
	t.mu.Lock()
	t.nw = nw
	kick := t.epKick
	t.mu.Unlock()
	select {
	case kick <- struct{}{}: // look pairing's name up again
	default:
	}
	t.warn(nw)
	eng.SetOffline(nw.Kind == NetworkNone)
	eng.NetworkChanged()
	// Not ready: say the new kind now. Ready: the engine is about to say
	// it is not (design §4.3), with the new kind.
	if s := eng.Snapshot(); !s.Ready {
		t.pushStatus(s)
	}
	return nil
}

// warn reports the network JSON's skipped entries.
func (t *Tunnel) warn(nw network) {
	if len(nw.Warnings) == 0 {
		return
	}
	t.mu.Lock()
	d := t.d
	t.mu.Unlock()
	msg := fmt.Sprintf("network: %d entries skipped: %v", len(nw.Warnings), nw.Warnings)
	d.event(&Event{Kind: KindWarning, Code: CodeBadAddress, Message: msg, AtMs: time.Now().UnixMilli()})
}

// localAddrs is the engine's LocalAddrs.
func (t *Tunnel) localAddrs() []netip.Prefix {
	t.mu.Lock()
	nw, tunnel := t.nw, t.tunnel
	t.mu.Unlock()
	return localAddrs(nw, runtime.GOOS, systemInterfaces, tunnel)
}

// Stop ends the tunnel: it closes WireGuard, the relay fallback and its
// connections, then returns; the stopped event follows (design §3.8, §4.4).
// Any thread, any number of times, also from a callback. From inside
// Protect or Resolve, on the thread the library called it on, it does not
// wait: the run is waiting on that call.
func (t *Tunnel) Stop() {
	t.mu.Lock()
	if !t.started {
		t.mu.Unlock()
		return
	}
	t.stopping = true
	cancel, done := t.cancel, t.done
	t.mu.Unlock()
	cancel()
	if !t.calls.inside() {
		<-done
	}
}

// Status is where the tunnel stands now.
func (t *Tunnel) Status() *Status {
	t.mu.Lock()
	eng, final := t.eng, t.final
	t.mu.Unlock()
	switch {
	case final != nil:
		s := *final
		return &s
	case eng == nil:
		return &Status{State: StateStopped}
	}
	return t.compute(eng.Snapshot())
}

// StatusJSON is Status as JSON (for an iOS extension to pass to its app).
func (t *Tunnel) StatusJSON() string {
	b, _ := json.Marshal(t.Status())
	return string(b)
}

// Diagnostics is the recent log, every level, without credentials (at
// most 256 KiB; also after the tunnel stopped): what the app exports when
// the user reports a problem. It holds IP addresses, ports, the remote
// address's name and the NAS's public key (design §7.6).
func (t *Tunnel) Diagnostics() string { return t.buf.String() }

// logf logs a line: always into Diagnostics, to Host.Log from the
// configured level up.
func (t *Tunnel) logf(level int, line string) {
	t.buf.add(level, line)
	t.mu.Lock()
	d, min := t.d, t.level
	t.mu.Unlock()
	if d != nil && level >= min {
		d.log(level, line)
	}
}

// traceLog takes the engine's trace (requests and answers with credentials
// hidden, checks, the relay fallback) as debug lines.
type traceLog struct{ t *Tunnel }

func (w traceLog) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		w.t.logf(LogDebug, "trace: "+line)
	}
	return len(p), nil
}

// wgLogger is wireguard-go's logger. A line that mentions private_key is
// dropped whole (design §7.4; it should never come).
func (t *Tunnel) wgLogger() *device.Logger {
	line := func(level int) func(string, ...interface{}) {
		return func(format string, args ...interface{}) {
			s := fmt.Sprintf(format, args...)
			if strings.Contains(s, "private_key") {
				return
			}
			t.logf(level, "wireguard: "+s)
		}
	}
	return &device.Logger{Verbosef: line(LogDebug), Errorf: line(LogWarn)}
}

// compute is the Status for the engine's State s.
func (t *Tunnel) compute(s engine.State) *Status {
	t.mu.Lock()
	wg, ctun, nw, firstAfter := t.wg, t.ctun, t.nw, t.firstAfter
	t.mu.Unlock()
	st := &Status{
		State:                 StateEstablishing,
		Path:                  s.Path.Type,
		Endpoint:              s.Path.Endpoint,
		Relay:                 s.Relay,
		Problem:               s.Problem,
		Network:               nw.Kind,
		FirstHandshakeAfterMs: firstAfter.Milliseconds(),
	}
	if s.Ready {
		st.State, st.Problem = StateReady, ""
	}
	if wg != nil {
		// Only these fields are kept: the answer also holds the private key.
		if get, err := wg.IpcGet(); err == nil {
			ws := engine.ParseStatus(get)
			st.RxBytes, st.TxBytes = ws.Rx, ws.Tx
			if !ws.LastHandshake.IsZero() {
				st.LastHandshakeMs = ws.LastHandshake.UnixMilli()
			}
		}
	}
	if ctun != nil {
		st.AppRxBytes, st.AppTxBytes = ctun.rx.Load(), ctun.tx.Load()
	}
	now := time.Now()
	t.mu.Lock()
	if st.State != t.state {
		t.state, t.stateSince = st.State, now
	}
	st.StateSinceMs = t.stateSince.UnixMilli()
	t.mu.Unlock()
	return st
}

// pushStatus queues the Status for s, unless it says what the last one
// said (counters and times aside).
func (t *Tunnel) pushStatus(s engine.State) {
	t.pushMu.Lock()
	defer t.pushMu.Unlock()
	st := t.compute(s)
	key := Status{State: st.State, Path: st.Path, Endpoint: st.Endpoint, Relay: st.Relay, Problem: st.Problem, Network: st.Network}
	t.mu.Lock()
	d, final := t.d, t.final
	t.mu.Unlock()
	if key == t.pushed || d == nil || final != nil {
		return
	}
	t.pushed = key
	t.logf(LogInfo, fmt.Sprintf("state: %s path %s %s relay %q problem %q network %q",
		st.State, st.Path, st.Endpoint, st.Relay, st.Problem, st.Network))
	d.status(st)
}

// onEvent is the engine's OnEvent.
func (t *Tunnel) onEvent(ev engine.Event) {
	e := &Event{Kind: ev.Kind, Code: ev.Code, Message: ev.Message, Fatal: ev.Fatal, AtMs: ev.At.UnixMilli(),
		Path: ev.Path.Type, Endpoint: ev.Path.Endpoint}
	t.mu.Lock()
	if ev.Kind == engine.KindFirstHandshake {
		// From Start, not from Run: WireGuard may shake hands before Run.
		after := ev.Elapsed + t.runAt.Sub(t.startAt)
		if after < time.Millisecond {
			after = time.Millisecond
		}
		t.firstAfter = after
		e.ElapsedMs = after.Milliseconds()
	}
	d := t.d
	t.mu.Unlock()
	level := LogInfo
	if ev.Fatal || ev.Kind == engine.KindWarning {
		level = LogWarn
	}
	t.logf(level, fmt.Sprintf("event: %s %s: %s", e.Kind, e.Code, e.Message))
	d.event(e)
}

// isAddrPort: is ep an IP address and port (no name to look up)?
func isAddrPort(ep string) bool {
	host, _, err := net.SplitHostPort(ep)
	if err != nil {
		return false
	}
	_, err = netip.ParseAddr(host)
	return err == nil
}
