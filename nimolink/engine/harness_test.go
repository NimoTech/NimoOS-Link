package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
	"github.com/NimoTech/NimoOS-Link/protocol"
	"github.com/NimoTech/NimoOS-Link/protocol/stun"
)

// fakeWG stands in for the wireguard-go device: it keeps the peer's
// endpoint, answers "get=1" with a handshake time the test sets, and records
// every configuration and rebind.
type fakeWG struct {
	mu          sync.Mutex
	port        uint16
	endpoint    string
	handshake   time.Time
	shakeOnSet  bool // a handshake as soon as the peer is pointed somewhere
	rx, tx      int64
	sets        []string
	binds       int
	allowedIPs  []string
	failNextSet bool
}

func (w *fakeWG) IpcGet() (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "listen_port=%d\npublic_key=00\n", w.port)
	if w.endpoint != "" {
		fmt.Fprintf(&b, "endpoint=%s\n", w.endpoint)
	}
	sec, nsec := int64(0), int64(0)
	if !w.handshake.IsZero() {
		sec, nsec = w.handshake.Unix(), int64(w.handshake.Nanosecond())
	}
	fmt.Fprintf(&b, "last_handshake_time_sec=%d\nlast_handshake_time_nsec=%d\nrx_bytes=%d\ntx_bytes=%d\n", sec, nsec, w.rx, w.tx)
	for _, a := range w.allowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a)
	}
	return b.String() + "\n", nil
}

func (w *fakeWG) IpcSet(s string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failNextSet {
		w.failNextSet = false
		return fmt.Errorf("refused")
	}
	w.sets = append(w.sets, s)
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "endpoint="); ok {
			w.endpoint = v
			if w.shakeOnSet {
				w.handshake = time.Now()
			}
		}
	}
	return nil
}

func (w *fakeWG) BindUpdate() error {
	w.mu.Lock()
	w.binds++
	w.mu.Unlock()
	return nil
}

func (w *fakeWG) setHandshake(t time.Time) { w.mu.Lock(); w.handshake = t; w.mu.Unlock() }
func (w *fakeWG) bindCount() int           { w.mu.Lock(); defer w.mu.Unlock(); return w.binds }
func (w *fakeWG) configs() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.sets...)
}

// openBind opens a real Bind on a loopback-reachable port and keeps reading
// it, so that STUN answers reach the Agent.
func openBind(t *testing.T) (*direct.Bind, *direct.Agent, uint16) {
	t.Helper()
	b := direct.NewBind(conn.NewDefaultBind())
	a := direct.NewAgent(b)
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, fn := range fns {
		wg.Add(1)
		go func(fn conn.ReceiveFunc) {
			defer wg.Done()
			n := b.BatchSize()
			bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			for {
				if _, err := fn(bufs, sizes, eps); err != nil {
					return
				}
			}
		}(fn)
	}
	t.Cleanup(func() { b.Close(); wg.Wait() })
	return b, a, port
}

// udpAnswerer answers STUN binding requests on loopback: a STUN service
// (key nil) or the NAS's signed checks (only those of session, signed with
// key).
func udpAnswerer(t *testing.T, session string, key []byte) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			m, err := stun.Parse(buf[:n])
			if err != nil || m.Type != stun.TypeBindingRequest {
				continue
			}
			if key != nil && (m.Username != session || !m.Verify(key)) {
				continue
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			_, _ = pc.WriteToUDPAddrPort(stun.BindingSuccess(m.TxID, from, key), from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// fakeRemote is the NAS's remote address: connect, and the relay fallback
// on the same host and port (told apart by ALPN, as on a real NAS).
type fakeRemote struct {
	t    *testing.T
	srv  *httptest.Server
	pool *x509.CertPool
	nas  netip.AddrPort // where the NAS's checks are answered
	key  []byte
	pub  string // the NAS's public key connect answers with

	mu          sync.Mutex
	connectAt   []time.Time
	status      int    // connect's answer; 0: 200 with a session
	message     string // with a status other than 200
	relayStatus byte
	relays      []*relayConnState
	hold        int           // the next this many connect requests get no answer (until the client gives up)
	relayHold   int           // the next this many relay connections get no status (until the client leaves)
	relayDials  int           // relay connections that presented a credential
	relayDelay  time.Duration // how long the relay takes to answer with its status
	connDelay   time.Duration // how long connect takes to answer
}

type relayConnState struct {
	mu     sync.Mutex
	closed bool
	conn   *tls.Conn
}

func (r *relayConnState) isClosed() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.closed }

// drop closes the connection from the NAS's side.
func (r *relayConnState) drop() { _ = r.conn.Close() }

func newFakeRemote(t *testing.T, nasPub string, relay bool) *fakeRemote {
	t.Helper()
	f := &fakeRemote{t: t, key: []byte("0123456789abcdef0123456789abcdef"), pub: nasPub}
	f.nas = udpAnswerer(t, "sess", f.key)
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.connect))
	protos := []string{"http/1.1"}
	if relay {
		protos = append(protos, protocol.FallbackALPN)
		f.srv.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
			protocol.FallbackALPN: func(_ *http.Server, c *tls.Conn, _ http.Handler) { f.relay(c) },
		}
	}
	f.srv.TLS = &tls.Config{NextProtos: protos}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	f.pool = x509.NewCertPool()
	f.pool.AddCert(f.srv.Certificate())
	return f
}

func (f *fakeRemote) connect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/gateway/direct/connect" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	f.connectAt = append(f.connectAt, time.Now())
	status, message, pub, nas, delay := f.status, f.message, f.pub, f.nas, f.connDelay
	hold := f.hold > 0
	if hold {
		f.hold--
	}
	f.mu.Unlock()
	time.Sleep(delay)
	if hold {
		_, _ = io.Copy(io.Discard, r.Body) // after that the server notices the client leave
		select {
		case <-r.Context().Done():
		case <-time.After(20 * time.Second):
		}
		return
	}
	if status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": status, "message": message})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": 200, "message": "ok", "data": map[string]interface{}{
		"session": "sess", "check_key": base64.RawURLEncoding.EncodeToString(f.key), "expires_in": 60,
		"nas_public_key": pub, "candidates": []direct.Candidate{{Type: "stun", Addr: nas.String()}},
	}})
}

func (f *fakeRemote) relay(c *tls.Conn) {
	buf := make([]byte, protocol.MaxFrame)
	if _, err := protocol.ReadFrame(c, buf); err != nil {
		return
	}
	f.mu.Lock()
	st, delay := f.relayStatus, f.relayDelay
	f.relayDials++
	hold := f.relayHold > 0
	if hold {
		f.relayHold--
	}
	f.mu.Unlock()
	if hold {
		_, _ = protocol.ReadFrame(c, buf) // until the client gives up
		return
	}
	time.Sleep(delay)
	if protocol.WriteFrame(c, []byte{st}) != nil || st != protocol.FallbackOK {
		return
	}
	rc := &relayConnState{conn: c}
	f.mu.Lock()
	f.relays = append(f.relays, rc)
	f.mu.Unlock()
	for {
		if _, err := protocol.ReadFrame(c, buf); err != nil {
			break
		}
	}
	rc.mu.Lock()
	rc.closed = true
	rc.mu.Unlock()
}

func (f *fakeRemote) setRelayStatus(st byte) { f.mu.Lock(); f.relayStatus = st; f.mu.Unlock() }

func (f *fakeRemote) holdConnects(n int) { f.mu.Lock(); f.hold = n; f.mu.Unlock() }

func (f *fakeRemote) holdRelays(n int) { f.mu.Lock(); f.relayHold = n; f.mu.Unlock() }

func (f *fakeRemote) slowRelay(d time.Duration) { f.mu.Lock(); f.relayDelay = d; f.mu.Unlock() }

func (f *fakeRemote) slowConnect(d time.Duration) { f.mu.Lock(); f.connDelay = d; f.mu.Unlock() }

func (f *fakeRemote) relayDialCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.relayDials }

// silenceChecks has connect name a NAS address where nothing answers: the
// checks wait their full 10 s.
func (f *fakeRemote) silenceChecks() {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { c.Close() })
	f.mu.Lock()
	f.nas = c.LocalAddr().(*net.UDPAddr).AddrPort()
	f.mu.Unlock()
}

func (f *fakeRemote) connects() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.connectAt) }

func (f *fakeRemote) connectsSince(t time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, at := range f.connectAt {
		if !at.Before(t) {
			n++
		}
	}
	return n
}

func (f *fakeRemote) relayConns() []*relayConnState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*relayConnState(nil), f.relays...)
}

func (f *fakeRemote) setConnect(status int, message string) {
	f.mu.Lock()
	f.status, f.message = status, message
	f.mu.Unlock()
}

// recorder keeps what the engine reported.
type recorder struct {
	mu     sync.Mutex
	states []State
	events []Event
	logs   []string
}

func (r *recorder) hooks() Hooks {
	return Hooks{
		OnState: func(s State) { r.mu.Lock(); r.states = append(r.states, s); r.mu.Unlock() },
		OnEvent: func(e Event) { r.mu.Lock(); r.events = append(r.events, e); r.mu.Unlock() },
		Log:     func(l Level, s string) { r.mu.Lock(); r.logs = append(r.logs, s); r.mu.Unlock() },
	}
}

func (r *recorder) eventList() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

func (r *recorder) stateList() []State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]State(nil), r.states...)
}

// rig is an engine wired to fakes, not yet running.
type rig struct {
	t      *testing.T
	cfg    Config
	wg     *fakeWG
	remote *fakeRemote
	rec    *recorder
	amu    sync.Mutex
	addrs  []netip.Prefix // what LocalAddrs says; setAddrs changes it
	opt    Options
	hooks  Hooks
	shake  bool               // WireGuard shakes hands as soon as it is pointed somewhere
	stop   context.CancelFunc // ends Run's context (set by start)
}

func newRig(t *testing.T, mode string, relay bool) *rig {
	t.Helper()
	cfg := testConfig(t)
	remote := newFakeRemote(t, cfg.NASPublicKey, relay)
	cfg.RemoteURL = remote.srv.URL
	cfg.STUNServer = udpAnswerer(t, "", nil).String()
	r := &rig{t: t, cfg: cfg, remote: remote, rec: &recorder{},
		addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}}
	r.opt = Options{Mode: mode, RootCAs: remote.pool}
	r.hooks = r.rec.hooks()
	r.hooks.LocalAddrs = func() []netip.Prefix {
		r.amu.Lock()
		defer r.amu.Unlock()
		return append([]netip.Prefix(nil), r.addrs...)
	}
	return r
}

func (r *rig) setAddrs(p ...netip.Prefix) { r.amu.Lock(); r.addrs = p; r.amu.Unlock() }

// start runs the engine until the test ends; done receives Run's result.
func (r *rig) start() (*Engine, chan error) {
	r.t.Helper()
	bind, agent, port := openBind(r.t)
	r.wg = &fakeWG{port: port, allowedIPs: []string{r.cfg.Subnet}, shakeOnSet: r.shake}
	if r.opt.Endpoint != "" {
		r.wg.endpoint = r.opt.Endpoint
	}
	e, err := New(r.cfg, r.wg, bind, agent, r.opt, r.hooks)
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	done, finished := make(chan error, 1), make(chan struct{})
	go func() { done <- e.Run(ctx); close(finished) }()
	r.t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(15 * time.Second):
			r.t.Error("Run did not end after its context")
		}
	})
	return e, done
}

// eventually waits up to d for cond.
func eventually(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("not within %s: %s", d, what)
}
