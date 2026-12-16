package engine

import (
	"strings"
	"testing"
	"time"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	priv, _, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, nasPub, _ := NewKeyPair()
	return Config{NAS: "http://192.168.1.118", DeviceToken: NewSecret("TOKEN"), PrivateKey: NewSecret(priv), NASPublicKey: nasPub, NASAddress: "100.64.7.1",
		ClientAddress: "100.64.7.5", Subnet: "100.64.7.0/24", Port: 51900, Endpoints: []string{"10.0.0.5:51900"}, Keepalive: 25, MTU: 1280}
}

func TestUAPIConfig(t *testing.T) {
	c := testConfig(t)
	got, err := UAPIConfig(c, "192.168.1.118:51900", nil)
	if err != nil {
		t.Fatal(err)
	}
	privHex, _ := HexKey(c.PrivateKey.Reveal())
	pubHex, _ := HexKey(c.NASPublicKey)
	want := "private_key=" + privHex + "\nreplace_peers=true\npublic_key=" + pubHex +
		"\nendpoint=192.168.1.118:51900\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=100.64.7.0/24\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// extra networks (testing only) come after the NAS's own
	got, _ = UAPIConfig(c, "192.168.1.118:51900", []string{"192.168.1.0/24"})
	if !strings.HasSuffix(got, "allowed_ip=100.64.7.0/24\nallowed_ip=192.168.1.0/24\n") {
		t.Fatalf("extra allowed: %s", got)
	}
	for name, mut := range map[string]func(*Config){
		"no private key": func(c *Config) { c.PrivateKey = Secret{} },
		"bad NAS key":    func(c *Config) { c.NASPublicKey = "nope" },
		"bad subnet":     func(c *Config) { c.Subnet = "100.64.7.0" },
	} {
		bad := testConfig(t)
		mut(&bad)
		if _, err := UAPIConfig(bad, "192.168.1.118:51900", nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := UAPIConfig(c, "not-an-endpoint", nil); err == nil {
		t.Error("an endpoint without a port was accepted")
	}
	if _, err := UAPIConfig(c, "192.168.1.118:51900", []string{"nonsense"}); err == nil {
		t.Error("a bad extra network was accepted")
	}
}

func TestChooseEndpoint(t *testing.T) {
	c := testConfig(t)
	// by default: the address the client paired with, on the tunnel's port
	if got, err := ChooseEndpoint(c, ""); err != nil || got != "192.168.1.118:51900" {
		t.Fatalf("default: %q %v", got, err)
	}
	if got, _ := ChooseEndpoint(c, "203.0.113.9:40000"); got != "203.0.113.9:40000" {
		t.Fatalf("override: %q", got)
	}
	c.NAS = "http://[fd00::5]:8080"
	if got, _ := ChooseEndpoint(c, ""); got != "[fd00::5]:51900" {
		t.Fatalf("ipv6: %q", got)
	}
	c.NAS = ""
	if got, _ := ChooseEndpoint(c, ""); got != "10.0.0.5:51900" {
		t.Fatalf("no NAS address: fall back to what pairing listed, got %q", got)
	}
	c.Endpoints = nil
	if _, err := ChooseEndpoint(c, ""); err == nil {
		t.Fatal("no endpoint at all, yet no error")
	}
}

func TestParseStatus(t *testing.T) {
	st := ParseStatus("private_key=00\nlisten_port=4242\npublic_key=ab\nendpoint=192.168.1.118:51900\nlast_handshake_time_sec=1760000000\nlast_handshake_time_nsec=5\nrx_bytes=1234\ntx_bytes=99\nerrno=0\n\n")
	if st.Endpoint != "192.168.1.118:51900" || st.Rx != 1234 || st.Tx != 99 || !st.LastHandshake.Equal(time.Unix(1760000000, 5)) {
		t.Fatalf("%+v", st)
	}
	// never shaken hands: the zero time
	st = ParseStatus("public_key=ab\nendpoint=192.168.1.118:51900\nlast_handshake_time_sec=0\nrx_bytes=0\ntx_bytes=148\n\n")
	if !st.LastHandshake.IsZero() || st.Tx != 148 {
		t.Fatalf("%+v", st)
	}
	if st := ParseStatus(""); st.Endpoint != "" || !st.LastHandshake.IsZero() {
		t.Fatalf("empty: %+v", st)
	}
}

func TestFreshPeerConfig(t *testing.T) {
	c := testConfig(t)
	pub, _ := HexKey(c.NASPublicKey)
	got := FreshPeerConfig(c, "127.77.0.1:9", AllowedIPs("public_key=x\nallowed_ip=100.64.7.0/24\nallowed_ip=192.0.2.9/32\n"))
	want := "public_key=" + pub + "\nremove=true\npublic_key=" + pub + "\nendpoint=127.77.0.1:9\npersistent_keepalive_interval=25\nallowed_ip=100.64.7.0/24\nallowed_ip=192.0.2.9/32\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// nothing read back: the NAS's network
	if got := FreshPeerConfig(c, "127.77.0.1:9", nil); !strings.HasSuffix(got, "allowed_ip=100.64.7.0/24\n") {
		t.Fatalf("%s", got)
	}
}

func TestValidatePairing(t *testing.T) {
	if err := ValidatePairing(testConfig(t)); err != nil {
		t.Fatalf("a good answer was refused: %v", err)
	}
	for name, mut := range map[string]func(*Config){
		"default route": func(c *Config) { c.Subnet = "0.0.0.0/0" },
		"private 10/8":  func(c *Config) { c.Subnet = "10.0.0.0/8" },
		"a /16":         func(c *Config) { c.Subnet = "100.64.0.0/16" },
		"outside CGNAT": func(c *Config) {
			c.Subnet = "100.128.7.0/24"
			c.NASAddress = "100.128.7.1"
			c.ClientAddress = "100.128.7.5"
		},
		"host bits in net":   func(c *Config) { c.Subnet = "100.64.7.5/24" },
		"not a network":      func(c *Config) { c.Subnet = "nope" },
		"NAS not .1":         func(c *Config) { c.NASAddress = "100.64.7.2" },
		"NAS elsewhere":      func(c *Config) { c.NASAddress = "100.64.8.1" },
		"client is host 1":   func(c *Config) { c.ClientAddress = "100.64.7.1" },
		"client is host 0":   func(c *Config) { c.ClientAddress = "100.64.7.0" },
		"client is host 255": func(c *Config) { c.ClientAddress = "100.64.7.255" },
		"client elsewhere":   func(c *Config) { c.ClientAddress = "100.64.8.5" },
		"client not an IP":   func(c *Config) { c.ClientAddress = "x" },
		"port 0":             func(c *Config) { c.Port = 0 },
		"port too big":       func(c *Config) { c.Port = 70000 },
		"mtu tiny":           func(c *Config) { c.MTU = 100 },
		"mtu huge":           func(c *Config) { c.MTU = 70000 },
		"keepalive huge":     func(c *Config) { c.Keepalive = 100000 },
		"keepalive negative": func(c *Config) { c.Keepalive = -1 },
		"NAS key empty":      func(c *Config) { c.NASPublicKey = "" },
		"no device token":    func(c *Config) { c.DeviceToken = Secret{} },
		"empty device token": func(c *Config) { c.DeviceToken = NewSecret("") },
		"NAS key not base64": func(c *Config) { c.NASPublicKey = "not a key" },
		"NAS key 31 bytes":   func(c *Config) { c.NASPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==" },
		"NAS key unpadded":   func(c *Config) { c.NASPublicKey = strings.TrimRight(c.NASPublicKey, "=") },
	} {
		c := testConfig(t)
		mut(&c)
		if err := ValidatePairing(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the edges that are fine
	c := testConfig(t)
	c.ClientAddress = "100.64.7.2"
	if err := ValidatePairing(c); err != nil {
		t.Errorf("host 2: %v", err)
	}
	c.ClientAddress = "100.64.7.254"
	if err := ValidatePairing(c); err != nil {
		t.Errorf("host 254: %v", err)
	}
}

func TestSTUNServerFor(t *testing.T) {
	for _, c := range []struct {
		cfg  Config
		want string
	}{
		{Config{STUNServer: "stun.example:3479", RemoteURL: "https://abc.relay-test.nimotech.ai"}, "stun.example:3479"},
		{Config{RemoteURL: "https://abc.relay-test.nimotech.ai"}, "abc.relay-test.nimotech.ai:3478"},
		{Config{}, ""},
	} {
		if got := STUNServerFor(c.cfg); got != c.want {
			t.Errorf("%+v: %q want %q", c.cfg, got, c.want)
		}
	}
}
