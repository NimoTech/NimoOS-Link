package fakenas

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
	"github.com/NimoTech/NimoOS-Link/protocol/stun"
)

// client is a device connected to a NAS through the engine, with an
// in-memory TUN that speaks TCP.
type client struct {
	eng *engine.Engine
	net *netstack.Net
}

func connect(t *testing.T, nas *NAS) *client {
	t.Helper()
	cfg := nas.Config(t)
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(cfg.ClientAddress)}, nil, cfg.MTU)
	if err != nil {
		t.Fatal(err)
	}
	bind := direct.NewBind(conn.NewDefaultBind())
	agent := direct.NewAgent(bind)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))
	endpoint, err := engine.ChooseEndpoint(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	uapi, err := engine.UAPIConfig(cfg, endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	away := []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}
	e, err := engine.New(cfg, dev, bind, agent, engine.Options{Endpoint: endpoint, RootCAs: nas.RootCAs()},
		engine.Hooks{LocalAddrs: func() []netip.Prefix { return away }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = e.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; dev.Close() })
	return &client{eng: e, net: tnet}
}

// get fetches http://<nas>/ over the tunnel.
func (c *client) get(nas string) (string, error) {
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext:       c.net.DialContext,
		DisableKeepAlives: true,
	}}
	resp, err := hc.Get("http://" + nas + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func waitGet(t *testing.T, c *client, nas string, d time.Duration, what string) {
	t.Helper()
	end := time.Now().Add(d)
	var last error
	for time.Now().Before(end) {
		body, err := c.get(nas)
		if err == nil && body == "nas ok" {
			return
		}
		last = err
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("%s: no \"nas ok\" within %s (%v; state %+v)", what, d, last, c.eng.Snapshot())
}

// The fake NAS answers over the tunnel, directly and through its relay.
func TestFakeNASAnswersOverTunnel(t *testing.T) {
	nas := Start(t, Options{})
	c := connect(t, nas)
	cfg := nas.Config(t)
	waitGet(t, c, cfg.NASAddress, 5*time.Second, "direct")
	if p := c.eng.Snapshot().Path.Type; p == "relay" || p == "" {
		t.Fatalf("path %q, want a direct one", p)
	}

	nas.BlockUDP(true)
	c.eng.NetworkChanged() // the round after it finds the old path silent
	waitGet(t, c, cfg.NASAddress, 20*time.Second, "relay")
	if p := c.eng.Snapshot().Path.Type; p != "relay" {
		t.Fatalf("path %q, want relay", p)
	}
	if nas.RelayAccepts() == 0 {
		t.Fatal("the relay accepted nothing")
	}
}

// Without UDP from the start the tunnel comes up over the relay; connect's
// answers and the relay's status follow the settings.
func TestFakeNASSettings(t *testing.T) {
	nas := Start(t, Options{NoUDP: true})
	c := connect(t, nas)
	waitGet(t, c, nas.Config(t).NASAddress, 5*time.Second, "relay")
	if p := c.eng.Snapshot().Path.Type; p != "relay" {
		t.Fatalf("path %q, want relay", p)
	}

	nas.SetConnect(http.StatusUnauthorized, "CLIENT_INVALID")
	api := &engine.API{Base: nas.Config(t).RemoteURL, HTTP: nas.HTTPClient()}
	_, err := api.Connect(context.Background(), nas.Config(t).DeviceToken, nil)
	var re *engine.RepairError
	if !errors.As(err, &re) || re.Code != "CLIENT_INVALID" {
		t.Fatalf("connect: %v", err)
	}
	before := nas.Connects()
	_, _ = api.Connect(context.Background(), nas.Config(t).DeviceToken, nil)
	if nas.Connects() != before+1 {
		t.Fatalf("connects %d, want %d", nas.Connects(), before+1)
	}

	nas.SetRelayStatus(1)
	_, err = engine.DialFallback(context.Background(), nas.Config(t), nil, nas.RootCAs(), nil)
	if !errors.As(err, &re) || re.Code != "RELAY_STATUS_1" {
		t.Fatalf("relay status 1: %v", err)
	}
	nas.SetRelayStatus(0)
	nas.BlockRelay(true)
	if _, err := engine.DialFallback(context.Background(), nas.Config(t), nil, nas.RootCAs(), nil); err == nil {
		t.Fatal("a blocked relay accepted a connection")
	}
}

// Its STUN service tells a client the address it sends from.
func TestFakeNASSTUN(t *testing.T) {
	nas := Start(t, Options{})
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	got, err := reflexive(pc, netip.MustParseAddrPort(nas.Config(t).STUNServer))
	if err != nil {
		t.Fatal(err)
	}
	if want := pc.LocalAddr().(*net.UDPAddr).AddrPort(); got != want {
		t.Fatalf("STUN says %s, want %s", got, want)
	}
}

// reflexive asks a STUN service which address pc sends from.
func reflexive(pc *net.UDPConn, server netip.AddrPort) (netip.AddrPort, error) {
	tx := stun.NewTxID()
	if _, err := pc.WriteToUDPAddrPort(stun.BindingRequest(tx, "", nil), server); err != nil {
		return netip.AddrPort{}, err
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, err := pc.Read(buf)
	if err != nil {
		return netip.AddrPort{}, err
	}
	m, err := stun.Parse(buf[:n])
	if err != nil {
		return netip.AddrPort{}, err
	}
	return m.Mapped, nil
}
