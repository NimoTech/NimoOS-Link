// Package fakenas is a NimoLink NAS inside the test's own process, for tests
// of the engine and the mobile library that need no root and no network:
//
//   - WireGuard (wireguard-go on an in-memory network stack) with a page at
//     http://100.91.200.1/ that answers "nas ok"; its UDP port also answers
//     the signed checks of the current connect session (PROTOCOL.md §4);
//   - connect and the relay fallback on one local TLS port, told apart by
//     ALPN as on a real NAS (PROTOCOL.md §5, §8); the relay hands packets to
//     WireGuard directly;
//   - a STUN service;
//   - gates: BlockUDP cuts WireGuard's UDP (and the checks), BlockRelay
//     closes the relay to new and open connections.
//
// Everything listens on 127.0.0.1 only.
package fakenas

import (
	"crypto/rand"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
	"github.com/NimoTech/NimoOS-Link/protocol"
	"github.com/NimoTech/NimoOS-Link/protocol/stun"
)

// The NAS's network (PROTOCOL.md §2): the NAS is .1, the one device .2.
const (
	Subnet        = "100.91.200.0/24"
	NASAddress    = "100.91.200.1"
	ClientAddress = "100.91.200.2"
)

// Options: the zero value is a NAS where everything works.
type Options struct {
	Keepalive     int    // the pairing's keepalive (seconds); 0: 25
	ConnectStatus int    // connect's HTTP status; 0 or 200: a session
	ConnectCode   string // connect's message with another status, e.g. CLIENT_INVALID
	RelayStatus   byte   // the relay's status frame (protocol.FallbackOK…)
	NoUDP         bool   // start with WireGuard's UDP blocked
	// Fixed credentials (tests that look for them); "" / nil: random.
	DeviceToken string
	ClientKey   string // the device's WireGuard private key, base64
	CheckKey    []byte // every session's check key (32 bytes)
}

// NAS is a running fake NAS. Start stops it when the test ends.
type NAS struct {
	keepalive  int
	nasPriv    string
	nasPub     string
	clientPriv string
	clientPub  string
	token      string
	key        []byte // the check key of every session
	dev        *device.Device
	bind       *direct.Bind
	gate       *gateBind
	udp        netip.AddrPort // WireGuard's port
	srv        *httptest.Server
	stunAddr   netip.AddrPort

	mu           sync.Mutex
	session      string
	connStatus   int
	connCode     string
	relayStatus  byte
	relayBlocked bool
	relayConn    *tls.Conn // the connection WireGuard's packets go to
	open         map[*tls.Conn]bool
	relayAccepts int
	connects     int
	conns        int    // TCP connections accepted (connect and relay)
	udpPackets   int    // UDP packets that reached WireGuard's port
	userAgent    string // of the last connect request
}

// Start runs a NAS until the test ends.
func Start(t testing.TB, opt Options) *NAS {
	t.Helper()
	n := &NAS{keepalive: opt.Keepalive, connStatus: opt.ConnectStatus, connCode: opt.ConnectCode,
		relayStatus: opt.RelayStatus, open: map[*tls.Conn]bool{}}
	if n.keepalive == 0 {
		n.keepalive = 25
	}
	var err error
	if n.nasPriv, n.nasPub, err = engine.NewKeyPair(); err != nil {
		t.Fatal(err)
	}
	if n.clientPriv, n.clientPub, err = engine.NewKeyPair(); err != nil {
		t.Fatal(err)
	}
	if opt.ClientKey != "" {
		priv, err := base64.StdEncoding.DecodeString(opt.ClientKey)
		if err != nil || len(priv) != 32 {
			t.Fatalf("fakenas: ClientKey %q is not a WireGuard key", opt.ClientKey)
		}
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		n.clientPriv, n.clientPub = opt.ClientKey, base64.StdEncoding.EncodeToString(pub)
	}
	n.token = "tok-" + randomString(18)
	if opt.DeviceToken != "" {
		n.token = opt.DeviceToken
	}
	n.key = make([]byte, 32)
	_, _ = rand.Read(n.key)
	if opt.CheckKey != nil {
		n.key = append([]byte(nil), opt.CheckKey...)
	}

	// WireGuard, its page, and the checks on its port.
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(NASAddress)}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	n.gate = &gateBind{seen: func() { n.mu.Lock(); n.udpPackets++; n.mu.Unlock() }}
	n.gate.blocked.Store(opt.NoUDP)
	n.bind = direct.NewBind(n.gate)
	n.bind.OnSTUN(n.answerCheck)
	n.dev = device.NewDevice(tunDev, n.bind, device.NewLogger(device.LogLevelSilent, ""))
	privHex, _ := engine.HexKey(n.nasPriv)
	pubHex, _ := engine.HexKey(n.clientPub)
	// The NAS keeps a peer reached over the internet alive every 10 s
	// (PROTOCOL.md §7); this one does it on every path, and as often as
	// the pairing's keepalive when that is shorter (for tests that watch
	// the counters).
	alive := min(10, n.keepalive)
	if err := n.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\n"+
		"persistent_keepalive_interval=%d\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", privHex, pubHex, alive, ClientAddress)); err != nil {
		t.Fatal(err)
	}
	if err := n.dev.Up(); err != nil {
		t.Fatal(err)
	}
	n.udp = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.gate.port())
	page, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	pageSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "nas ok")
	}), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = pageSrv.Serve(page) }()

	// connect and the relay on one TLS port.
	n.srv = httptest.NewUnstartedServer(http.HandlerFunc(n.connect))
	n.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			n.mu.Lock()
			n.conns++
			n.mu.Unlock()
		}
	}
	n.srv.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		protocol.FallbackALPN: func(_ *http.Server, c *tls.Conn, _ http.Handler) { n.relay(c) },
	}
	n.srv.TLS = &tls.Config{NextProtos: []string{"http/1.1", protocol.FallbackALPN}}
	n.srv.StartTLS()

	stunPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	n.stunAddr = stunPC.LocalAddr().(*net.UDPAddr).AddrPort()
	go serveSTUN(stunPC)

	t.Cleanup(func() {
		n.mu.Lock()
		n.relayBlocked = true
		for c := range n.open {
			c.Close()
		}
		n.mu.Unlock()
		n.srv.Close()
		_ = pageSrv.Close()
		n.dev.Close()
		stunPC.Close()
	})
	return n
}

// Config is a pairing that reaches this NAS: its WireGuard port is
// pairing's endpoint, its TLS port the remote address (trust RootCAs).
func (n *NAS) Config(t testing.TB) engine.Config {
	return engine.Config{
		Username:      "nimoos",
		DeviceID:      30,
		DeviceToken:   engine.NewSecret(n.token),
		PrivateKey:    engine.NewSecret(n.clientPriv),
		NASPublicKey:  n.nasPub,
		NASAddress:    NASAddress,
		ClientAddress: ClientAddress,
		Subnet:        Subnet,
		Port:          int(n.udp.Port()),
		Endpoints:     []string{n.udp.String()},
		RemoteURL:     n.srv.URL,
		Keepalive:     n.keepalive,
		MTU:           1280,
		STUNServer:    n.stunAddr.String(),
	}
}

// RootCAs trusts the NAS's TLS certificate.
func (n *NAS) RootCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(n.srv.Certificate())
	return pool
}

// HTTPClient is a client that trusts the NAS's TLS certificate.
func (n *NAS) HTTPClient() *http.Client { return n.srv.Client() }

// UDP is where WireGuard (and the checks) listen.
func (n *NAS) UDP() netip.AddrPort { return n.udp }

// BlockUDP drops every UDP packet to and from WireGuard's port (checks
// included), as a network without UDP would. The relay is not affected.
func (n *NAS) BlockUDP(block bool) { n.gate.blocked.Store(block) }

// BlockRelay makes the relay refuse new connections and close the open ones.
func (n *NAS) BlockRelay(block bool) {
	n.mu.Lock()
	n.relayBlocked = block
	var open []*tls.Conn
	if block {
		for c := range n.open {
			open = append(open, c)
		}
	}
	n.mu.Unlock()
	for _, c := range open {
		c.Close()
	}
}

// SetConnect sets connect's answer: status 0 or 200 a session, else that
// status with code as its message.
func (n *NAS) SetConnect(status int, code string) {
	n.mu.Lock()
	n.connStatus, n.connCode = status, code
	n.mu.Unlock()
}

// SetRelayStatus sets the relay's status frame for new connections.
func (n *NAS) SetRelayStatus(b byte) {
	n.mu.Lock()
	n.relayStatus = b
	n.mu.Unlock()
}

// RelayAccepts counts the relay connections the NAS took (refused ones too).
func (n *NAS) RelayAccepts() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.relayAccepts
}

// Conns counts the TCP connections the NAS accepted (connect's and the
// relay's).
func (n *NAS) Conns() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.conns
}

// UDPPackets counts the UDP packets that reached WireGuard's port (blocked
// ones too).
func (n *NAS) UDPPackets() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.udpPackets
}

// UserAgent is the User-Agent of the last connect request.
func (n *NAS) UserAgent() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.userAgent
}

// Connects counts connect requests.
func (n *NAS) Connects() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.connects
}

func (n *NAS) connect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/gateway/direct/connect" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	n.mu.Lock()
	n.connects++
	n.userAgent = r.Header.Get("User-Agent")
	status, code := n.connStatus, n.connCode
	n.mu.Unlock()
	if (status == 0 || status == http.StatusOK) && r.Header.Get("X-NimoLink-Device") != n.token {
		status, code = http.StatusUnauthorized, "CLIENT_INVALID"
	}
	w.Header().Set("Content-Type", "application/json")
	if status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": status, "message": code})
		return
	}
	session := randomString(16)
	n.mu.Lock()
	n.session = session
	n.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": 200, "message": "ok", "data": map[string]interface{}{
		"session": session, "check_key": base64.RawURLEncoding.EncodeToString(n.key), "expires_in": 60,
		"nas_public_key": n.nasPub, "candidates": []direct.Candidate{{Type: "stun", Addr: n.udp.String()}},
	}})
}

// answerCheck answers a signed check of the current session (on
// WireGuard's port, through the gate).
func (n *NAS) answerCheck(pkt []byte, from netip.AddrPort) {
	m, err := stun.Parse(pkt)
	if err != nil || m.Type != stun.TypeBindingRequest {
		return
	}
	n.mu.Lock()
	session := n.session
	n.mu.Unlock()
	if session == "" || m.Username != session || !m.Verify(n.key) {
		return
	}
	_ = n.bind.SendTo(stun.BindingSuccess(m.TxID, from, n.key), from)
}

// relay is one fallback connection: the device token, the status, then
// WireGuard's packets both ways. A newer connection takes over from an
// older one, as on a real NAS.
func (n *NAS) relay(c *tls.Conn) {
	n.mu.Lock()
	n.relayAccepts++
	refused := n.relayBlocked
	if !refused {
		n.open[c] = true
	}
	n.mu.Unlock()
	if refused {
		return // the server closes it
	}
	defer func() {
		n.mu.Lock()
		delete(n.open, c)
		ours := n.relayConn == c
		if ours {
			n.relayConn = nil
		}
		n.mu.Unlock()
		if ours {
			n.bind.SetRelay(nil)
		}
	}()
	buf := make([]byte, protocol.MaxFrame)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	tok, err := protocol.ReadFrame(c, buf)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	n.mu.Lock()
	st := n.relayStatus
	n.mu.Unlock()
	if st == protocol.FallbackOK && string(tok) != n.token {
		st = 1
	}
	if protocol.WriteFrame(c, []byte{st}) != nil || st != protocol.FallbackOK {
		return
	}
	n.mu.Lock()
	old := n.relayConn
	n.relayConn = c
	n.mu.Unlock()
	if old != nil {
		old.Close()
	}
	n.bind.SetRelay(c) // WireGuard's packets for the relay endpoint go to c, framed
	for {
		pkt, err := protocol.ReadFrame(c, buf)
		if err != nil {
			return
		}
		n.bind.DeliverRelay(pkt)
	}
}

func serveSTUN(pc *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		k, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		m, err := stun.Parse(buf[:k])
		if err != nil || m.Type != stun.TypeBindingRequest {
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		_, _ = pc.WriteToUDPAddrPort(stun.BindingSuccess(m.TxID, from, nil), from)
	}
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// gateBind is WireGuard's UDP on 127.0.0.1, with a gate that drops every
// packet both ways while blocked.
type gateBind struct {
	seen    func() // a packet arrived
	blocked atomic.Bool
	mu      sync.Mutex
	pc      *net.UDPConn
}

func (b *gateBind) port() uint16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pc == nil {
		return 0
	}
	return uint16(b.pc.LocalAddr().(*net.UDPAddr).Port)
}

func (b *gateBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	b.pc = pc
	b.mu.Unlock()
	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			k, from, err := pc.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			b.seen()
			if b.blocked.Load() {
				continue
			}
			sizes[0] = k
			eps[0] = endpoint(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, uint16(pc.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *gateBind) Close() error {
	b.mu.Lock()
	pc := b.pc
	b.mu.Unlock()
	if pc == nil {
		return nil
	}
	return pc.Close()
}

func (b *gateBind) SetMark(uint32) error { return nil }

func (b *gateBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.blocked.Load() {
		return nil // lost on the way
	}
	b.mu.Lock()
	pc := b.pc
	b.mu.Unlock()
	to := netip.AddrPort(ep.(endpoint))
	for _, p := range bufs {
		if _, err := pc.WriteToUDPAddrPort(p, to); err != nil {
			return err
		}
	}
	return nil
}

func (b *gateBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return endpoint(ap), nil
}

func (b *gateBind) BatchSize() int { return 1 }

// endpoint is a peer's address.
type endpoint netip.AddrPort

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e endpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}
func (e endpoint) DstIP() netip.Addr { return netip.AddrPort(e).Addr() }
func (e endpoint) SrcIP() netip.Addr { return netip.Addr{} }
