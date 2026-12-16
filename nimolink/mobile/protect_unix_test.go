//go:build unix

package nimolink

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
	"github.com/NimoTech/NimoOS-Link/nimolink/internal/fakenas"
)

// sockInfo: what kind of socket fd is, and whether it is connected yet.
func sockInfo(fd int) (typ int, connected bool) {
	typ, _ = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	_, err := unix.Getpeername(fd)
	return typ, err == nil
}

// fdBind is WireGuard's UDP on 127.0.0.1 and ::1 that shows its sockets
// (conn.PeekLookAtSocketFd), as Android's StdNetBind does. It counts the
// packets sent on each opening's sockets.
type fdBind struct {
	mu     sync.Mutex
	v4, v6 *net.UDPConn
	opens  int
	sent   map[int]int // opening -> packets sent
}

func (b *fdBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	v4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	actual := uint16(v4.LocalAddr().(*net.UDPAddr).Port)
	v6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: int(actual)})
	if err != nil {
		v6 = nil // no IPv6 here
	}
	b.mu.Lock()
	b.v4, b.v6 = v4, v6
	b.opens++
	b.mu.Unlock()
	fns := []conn.ReceiveFunc{receiveOn(v4)}
	if v6 != nil {
		fns = append(fns, receiveOn(v6))
	}
	return fns, actual, nil
}

func receiveOn(pc *net.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		k, from, err := pc.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = k
		eps[0] = testEndpoint(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
		return 1, nil
	}
}

func (b *fdBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, pc := range []*net.UDPConn{b.v4, b.v6} {
		if pc != nil {
			pc.Close()
		}
	}
	return nil
}

func (b *fdBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	to := netip.AddrPort(ep.(testEndpoint))
	b.mu.Lock()
	pc, open := b.v4, b.opens
	if !to.Addr().Is4() {
		pc = b.v6
	}
	b.mu.Unlock()
	if pc == nil {
		return net.ErrClosed
	}
	for _, p := range bufs {
		if _, err := pc.WriteToUDPAddrPort(p, to); err != nil {
			return err
		}
		b.mu.Lock()
		if b.sent == nil {
			b.sent = map[int]int{}
		}
		b.sent[open]++
		b.mu.Unlock()
	}
	return nil
}

func (b *fdBind) sentOn(open int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent[open]
}

func (b *fdBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	return testEndpoint(ap), err
}
func (b *fdBind) SetMark(uint32) error { return nil }
func (b *fdBind) BatchSize() int       { return 1 }

func (b *fdBind) PeekLookAtSocketFd4() (int, error) { return b.fd(false) }
func (b *fdBind) PeekLookAtSocketFd6() (int, error) { return b.fd(true) }

func (b *fdBind) fd(six bool) (int, error) {
	b.mu.Lock()
	pc := b.v4
	if six {
		pc = b.v6
	}
	b.mu.Unlock()
	if pc == nil {
		return -1, net.ErrClosed
	}
	rc, err := pc.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd := -1
	err = rc.Control(func(f uintptr) { fd = int(f) })
	return fd, err
}

type testEndpoint netip.AddrPort

func (e testEndpoint) ClearSrc()           {}
func (e testEndpoint) SrcToString() string { return "" }
func (e testEndpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e testEndpoint) DstToBytes() []byte  { b, _ := netip.AddrPort(e).MarshalBinary(); return b }
func (e testEndpoint) DstIP() netip.Addr   { return netip.AddrPort(e).Addr() }
func (e testEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

var _ conn.PeekLookAtSocketFd = (*fdBind)(nil)

// haveIPv6Loopback: can this machine listen on ::1?
func haveIPv6Loopback() bool {
	pc, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		return false
	}
	pc.Close()
	return true
}

// protects records Host.Protect's calls by socket type.
type protects struct {
	mu        sync.Mutex
	udp, tcp  int
	connected int // sockets already connected when protected
}

func (p *protects) record(fd int) int {
	typ, connected := sockInfo(fd)
	p.mu.Lock()
	defer p.mu.Unlock()
	switch typ {
	case unix.SOCK_DGRAM:
		p.udp++
	case unix.SOCK_STREAM:
		p.tcp++
	}
	if connected {
		p.connected++
	}
	return typ
}

func (p *protects) counts() (udp, tcp, connected int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.udp, p.tcp, p.connected
}

// Every connection to the NAS (connect's HTTPS, the relay's TLS) is
// protected before it connects, so before the NAS gets a byte.
func TestProtectEveryDial(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true})
	h := newHost()
	var p protects
	h.protect = func(fd int) bool { p.record(fd); return true }
	start(t, nas, h, away, nil)
	h.waitStatus(t, 10*time.Second, "ready on the relay", func(s Status) bool { return ready(s) && s.Path == PathRelay })
	_, tcp, connected := p.counts()
	if nas.Connects() == 0 || nas.RelayAccepts() == 0 {
		t.Fatalf("connect %d, relay %d: both should have been used", nas.Connects(), nas.RelayAccepts())
	}
	if connected != 0 || tcp < nas.Conns() {
		t.Fatalf("%d TCP sockets protected (%d already connected), the NAS took %d connections", tcp, connected, nas.Conns())
	}
}

func TestProtectBindSockets(t *testing.T) {
	want := 1
	if haveIPv6Loopback() {
		want = 2
	}
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	var p protects
	h.protect = func(fd int) bool { p.record(fd); return true }
	r := startHooks(t, NewTunnel(h), nas, away, nil, testHooks{bind: &fdBind{}})
	h.waitStatus(t, 10*time.Second, "ready", ready)
	if udp, _, _ := p.counts(); udp != want {
		t.Fatalf("%d UDP sockets protected at the start, want %d (v4, v6)", udp, want)
	}
	if err := r.tn.NetworkChanged(`{"kind":"cellular","addresses":[{"addr":"198.51.100.7/24"}]}`); err != nil {
		t.Fatal(err)
	}
	h.waitStatus(t, 5*time.Second, "ready again", ready)
	if udp, _, _ := p.counts(); udp != 2*want {
		t.Fatalf("%d UDP sockets protected after a network change, want %d", udp, 2*want)
	}
}

func TestProtectFailsAtStart(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	h.protect = func(fd int) bool { typ, _ := sockInfo(fd); return typ != unix.SOCK_DGRAM }
	cfg := nas.Config(t)
	dev, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(cfg.ClientAddress)}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	tn := NewTunnel(h)
	nw, _ := parseNetwork(away, tunnelPrefix(cfg))
	err = tn.startWithTUN(cfg, options{LogLevel: engine.LevelDebug}, dev, nw, testHooks{roots: nas.RootCAs(), bind: &fdBind{}})
	if err == nil || !strings.HasPrefix(err.Error(), ErrorProtectFailed+": ") {
		tn.Stop()
		t.Fatalf("Start: %v", err)
	}
	time.Sleep(time.Second)
	if n := nas.UDPPackets(); n != 0 {
		t.Fatalf("the NAS got %d UDP packets", n)
	}
	if ss, es := h.snapshot(); len(ss)+len(es) != 0 || tn.Status().State != StateStopped {
		t.Fatalf("a failed Start, yet %v %v", ss, es)
	}
	// Nothing runs: the next Start may go.
	h.protect = nil
	start(t, nas, newHost(), away, nil)
}

// Design §10.1: refused on the socket a network change opens.
func TestProtectFailsAfterBindUpdate(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	var refuse atomic.Bool
	h.protect = func(fd int) bool {
		typ, _ := sockInfo(fd)
		return !(typ == unix.SOCK_DGRAM && refuse.Load())
	}
	b := &fdBind{}
	r := startHooks(t, NewTunnel(h), nas, away, nil, testHooks{bind: b})
	h.waitStatus(t, 10*time.Second, "ready", ready)
	refuse.Store(true)
	if err := r.tn.NetworkChanged(`{"kind":"cellular","addresses":[{"addr":"198.51.100.7/24"}]}`); err != nil {
		t.Fatal(err)
	}
	st := h.waitEvent(t, 5*time.Second, KindStopped)
	_, es := h.snapshot()
	pf := es[len(es)-2]
	if pf.Kind != KindProtectFailed || pf.Code != CodeProtectFailed || !pf.Fatal || st.Code != CodeProtectFailed {
		t.Fatalf("events %+v", es)
	}
	b.mu.Lock()
	opens := b.opens
	b.mu.Unlock()
	if opens != 2 || b.sentOn(2) != 0 {
		t.Fatalf("%d openings; %d packets sent on the refused one", opens, b.sentOn(2))
	}
}

func TestProtectFailsOnDial(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true})
	h := newHost()
	h.protect = func(fd int) bool { typ, _ := sockInfo(fd); return typ != unix.SOCK_STREAM }
	start(t, nas, h, away, nil)
	st := h.waitEvent(t, 10*time.Second, KindStopped)
	_, es := h.snapshot()
	pf := es[len(es)-2]
	if pf.Kind != KindProtectFailed || !pf.Fatal || st.Code != CodeProtectFailed {
		t.Fatalf("events %+v", es)
	}
	if n := h.count(KindProtectFailed); n != 1 {
		t.Fatalf("%d protect_failed events", n)
	}
	if nas.RelayAccepts() != 0 || nas.Conns() != 0 {
		t.Fatalf("the NAS took %d connections (%d relay)", nas.Conns(), nas.RelayAccepts())
	}
}

func TestResolveHook(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true})
	h := newHost()
	var asked sync.Map
	h.resolve = func(name string) string {
		asked.Store(name, true)
		if name == "example.com" { // in the NAS's test certificate
			return "127.0.0.1"
		}
		return ""
	}
	start(t, nas, h, away, func(c *engine.Config, _ *options) {
		u, _ := url.Parse(c.RemoteURL)
		c.RemoteURL = "https://example.com:" + u.Port()
	})
	h.waitStatus(t, 10*time.Second, "ready on the relay", func(s Status) bool { return ready(s) && s.Path == PathRelay })
	if _, ok := asked.Load("example.com"); !ok || nas.Connects() == 0 {
		t.Fatalf("the remote address was not looked up through the app (connect %d)", nas.Connects())
	}
	// "" from the app: the system's resolver.
	addrs, err := hostResolve(newHost(), &hostCalls{})(context.Background(), "localhost")
	if err != nil || len(addrs) == 0 || !addrs[0].IsLoopback() {
		t.Fatalf("localhost through the system: %v %v", addrs, err)
	}
	if got, err := hostResolve(&fakeHost{resolve: func(string) string { return "::1, 10.0.0.1,junk" }}, &hostCalls{})(context.Background(), "x"); err != nil ||
		len(got) != 2 || got[0] != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("the app's list, IPv4 first: %v %v", got, err)
	}
}

func TestUserAgent(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	start(t, nas, h, away, nil)
	end := time.Now().Add(10 * time.Second)
	for nas.Connects() == 0 && time.Now().Before(end) {
		time.Sleep(100 * time.Millisecond)
	}
	ua := nas.UserAgent()
	if !strings.HasPrefix(ua, "nimolink-mobile/") || !strings.HasSuffix(ua, "("+runtime.GOOS+")") {
		t.Fatalf("User-Agent %q", ua)
	}
}

// Stop from inside Protect returns: the run waits on that very call.
func TestStopFromProtect(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true})
	h := newHost()
	tn := NewTunnel(h)
	took := make(chan time.Duration, 1)
	var once sync.Once
	h.protect = func(fd int) bool {
		if typ, _ := sockInfo(fd); typ == unix.SOCK_STREAM {
			once.Do(func() {
				t0 := time.Now()
				tn.Stop()
				took <- time.Since(t0)
			})
		}
		return true
	}
	startOn(t, tn, nas, away, nil)
	select {
	case d := <-took:
		if d > time.Second {
			t.Fatalf("Stop in Protect took %s", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Stop in Protect did not return")
	}
	if e := h.waitEvent(t, 5*time.Second, KindStopped); e.Code != CodeHostStop {
		t.Fatalf("stopped %+v", e)
	}
}

// A name with no address is an error, never a nil connection.
func TestDialNoAddress(t *testing.T) {
	dial := protectedDial(newHost(), &hostCalls{}, func(context.Context, string) ([]netip.Addr, error) { return nil, nil }, func(error) {})
	c, err := dial(context.Background(), "tcp", "nas.example:443")
	if c != nil || err == nil {
		t.Fatalf("%v %v", c, err)
	}
	if !strings.Contains(err.Error(), "nas.example") {
		t.Fatalf("the error does not name the host: %v", err)
	}
}

// Stop from another thread while a Resolve is under way waits like any
// Stop: only Stop from inside that call does not.
func TestStopWaitsForAnotherThreadsHostCall(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{NoUDP: true})
	h := newHost()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.resolve = func(name string) string {
		if name != "example.com" {
			return ""
		}
		once.Do(func() { close(entered); <-release })
		return "127.0.0.1"
	}
	r := start(t, nas, h, away, func(c *engine.Config, _ *options) {
		u, _ := url.Parse(c.RemoteURL)
		c.RemoteURL = "https://example.com:" + u.Port()
	})
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the remote address was never looked up")
	}
	stopped := make(chan struct{})
	go func() { r.tn.Stop(); close(stopped) }()
	select {
	case <-stopped:
		close(release)
		t.Fatal("Stop returned while another thread's Resolve was under way: nothing was closed yet")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return")
	}
	runningMu.Lock()
	still := running == r.tn
	runningMu.Unlock()
	if still {
		t.Fatal("Stop returned before the tunnel let go of the process")
	}
}

// No remote address and pairing's address is a name: Start does not look it
// up; the app's resolver does, and the tunnel comes up on it.
func TestEndpointNameThroughTheHost(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	var asked atomic.Int32
	h.resolve = func(name string) string {
		if name == "nas.test" {
			asked.Add(1)
			return "127.0.0.1"
		}
		return ""
	}
	r := start(t, nas, h, away, func(c *engine.Config, _ *options) {
		c.RemoteURL, c.NAS, c.Endpoints = "", "http://nas.test", nil
	})
	h.waitStatus(t, 10*time.Second, "ready on pairing's endpoint", func(s Status) bool { return ready(s) && s.Path == PathEndpoint })
	if asked.Load() == 0 || nas.UDPPackets() == 0 {
		t.Fatalf("the name was not looked up through the app (%d), or nothing reached the NAS (%d)", asked.Load(), nas.UDPPackets())
	}
	if d := r.tn.Diagnostics(); !strings.Contains(d, "endpoint: nas.test:"+strconv.Itoa(int(nas.UDP().Port()))+" is 127.0.0.1:") {
		t.Fatalf("no endpoint line:\n%s", d)
	}
	// A new network: the name is looked up again.
	before := asked.Load()
	if err := r.tn.NetworkChanged(away); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for asked.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("the name was not looked up again after the network changed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A lookup that fails after a network change is tried again, also when an
// earlier one had succeeded.
func TestEndpointNameRetriedAfterAFailure(t *testing.T) {
	old := endpointRetry
	endpointRetry = 100 * time.Millisecond
	t.Cleanup(func() { endpointRetry = old })
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	var asked atomic.Int32
	var failing atomic.Bool
	h.resolve = func(name string) string {
		if name != "nas.test" {
			return ""
		}
		asked.Add(1)
		if failing.Load() {
			return "no-such-address"
		}
		return "127.0.0.1"
	}
	r := start(t, nas, h, away, func(c *engine.Config, _ *options) {
		c.RemoteURL, c.NAS, c.Endpoints = "", "http://nas.test", nil
	})
	h.waitStatus(t, 10*time.Second, "ready on pairing's endpoint", func(s Status) bool { return ready(s) && s.Path == PathEndpoint })
	failing.Store(true)
	before := asked.Load()
	if err := r.tn.NetworkChanged(away); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for asked.Load() < before+3 { // the failed lookup, then retries
		if time.Now().After(deadline) {
			t.Fatalf("%d lookups after the network changed: a failed one is not tried again", asked.Load()-before)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
