package nimolink

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

// exampleConfig is design §3.3's example, with real keys.
func exampleConfig(t *testing.T) map[string]interface{} {
	t.Helper()
	priv, _, err := engine.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, nasPub, _ := engine.NewKeyPair()
	return map[string]interface{}{
		"pairing": map[string]interface{}{
			"device_id":      30,
			"device_token":   "tok-example",
			"nas_public_key": nasPub,
			"nas_address":    "100.91.200.1",
			"client_address": "100.91.200.2",
			"subnet":         "100.91.200.0/24",
			"port":           51900,
			"endpoints":      []string{"192.168.1.118:51900"},
			"remote_url":     "https://k7f3x2ab2m.mynimo.link",
			"keepalive":      25,
			"mtu":            1280,
			"stun_server":    "link.mynimo.link:3478",
		},
		"private_key": priv,
		"pair_host":   "192.168.1.120",
		"options":     map[string]interface{}{"log_level": "info", "path_mode": "auto"},
	}
}

func encode(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Every rule of PROTOCOL.md §2 step 4, and the private key.
func TestCheckConfigRejects(t *testing.T) {
	_, pub31, _ := engine.NewKeyPair()
	raw, _ := base64.StdEncoding.DecodeString(pub31)
	short := base64.StdEncoding.EncodeToString(raw[:31])
	for _, tc := range []struct {
		name  string
		field string // in pairing, or "private_key"
		value interface{}
	}{
		{"subnet not /24", "subnet", "100.91.200.0/25"},
		{"subnet outside 100.64.0.0/10", "subnet", "192.168.7.0/24"},
		{"subnet with host bits", "subnet", "100.91.200.5/24"},
		{"nas_address not .1", "nas_address", "100.91.200.9"},
		{"client_address .1", "client_address", "100.91.200.1"},
		{"client_address .255", "client_address", "100.91.200.255"},
		{"port 0", "port", 0},
		{"mtu 575", "mtu", 575},
		{"keepalive 601", "keepalive", 601},
		{"nas_public_key 31 bytes", "nas_public_key", short},
		{"device_token empty", "device_token", ""},
		{"private_key not 32 bytes", "private_key", short},
	} {
		c := exampleConfig(t)
		if tc.field == "private_key" {
			c["private_key"] = tc.value
		} else {
			c["pairing"].(map[string]interface{})[tc.field] = tc.value
		}
		err := CheckConfig(encode(t, c))
		if err == nil || !strings.HasPrefix(err.Error(), ErrorBadConfig+": ") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if err := CheckConfig(encode(t, exampleConfig(t))); err != nil {
		t.Fatalf("the example: %v", err)
	}
	if err := CheckConfig("{not json"); err == nil || !strings.HasPrefix(err.Error(), ErrorBadConfig+": ") {
		t.Fatalf("not JSON: %v", err)
	}
}

func TestTunnelSettings(t *testing.T) {
	c := exampleConfig(t)
	s, err := TunnelSettings(encode(t, c))
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{Address: "100.91.200.2", PrefixLength: 24, SubnetMask: "255.255.255.0", Route: "100.91.200.0", MTU: 1280, NASAddress: "100.91.200.1"}
	if *s != want {
		t.Fatalf("got %+v, want %+v", *s, want)
	}
	c["pairing"].(map[string]interface{})["mtu"] = 0
	if s, err = TunnelSettings(encode(t, c)); err != nil || s.MTU != 1280 {
		t.Fatalf("mtu 0: %+v %v", s, err)
	}
	c["pairing"].(map[string]interface{})["mtu"] = 1400
	if s, err = TunnelSettings(encode(t, c)); err != nil || s.MTU != 1400 {
		t.Fatalf("mtu 1400: %+v %v", s, err)
	}
}

func TestGenerateKeyPair(t *testing.T) {
	a, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err1 := base64.StdEncoding.DecodeString(a.PrivateKey)
	pub, err2 := base64.StdEncoding.DecodeString(a.PublicKey)
	if err1 != nil || err2 != nil || len(priv) != 32 || len(pub) != 32 {
		t.Fatalf("not two 32-byte keys: %q %q", a.PrivateKey, a.PublicKey)
	}
	want, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil || string(want) != string(pub) {
		t.Fatal("the public key is not the private key's")
	}
	if a.PrivateKey == b.PrivateKey {
		t.Fatal("two calls, one key")
	}
}

func TestParseConfigOptions(t *testing.T) {
	for _, tc := range []struct {
		mode    interface{} // nil: left out
		want    string      // engine's mode
		wantErr bool
	}{
		{nil, "", false},
		{"auto", "", false},
		{"relay", "relay", false},
		{"direct", "direct", false},
		{"fast", "", true},
	} {
		c := exampleConfig(t)
		opts := map[string]interface{}{"log_level": "debug", "some_new_option": true}
		if tc.mode != nil {
			opts["path_mode"] = tc.mode
		}
		c["options"] = opts
		c["a_field_from_later"] = []int{1, 2}
		cfg, o, err := parseConfig(encode(t, c))
		if tc.wantErr {
			if err == nil || !strings.HasPrefix(err.Error(), ErrorBadConfig+": ") {
				t.Errorf("path_mode %v: %v", tc.mode, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("path_mode %v: %v", tc.mode, err)
			continue
		}
		if o.PathMode != tc.want || o.LogLevel != engine.LevelDebug || o.PairHost != "192.168.1.120" {
			t.Errorf("path_mode %v: options %+v", tc.mode, o)
		}
		if cfg.DeviceToken.Reveal() != "tok-example" || cfg.Port != 51900 || cfg.STUNServer != "link.mynimo.link:3478" {
			t.Errorf("config %+v", cfg)
		}
		if ep, err := engine.ChooseEndpoint(cfg, ""); err != nil || ep != "192.168.1.120:51900" {
			t.Errorf("start endpoint %q %v, want pair_host:port", ep, err)
		}
	}
	c6 := exampleConfig(t)
	c6["pair_host"] = "fd00::118"
	if cfg, _, err := parseConfig(encode(t, c6)); err != nil {
		t.Fatal(err)
	} else if ep, _ := engine.ChooseEndpoint(cfg, ""); ep != "[fd00::118]:51900" {
		t.Fatalf("IPv6 pair_host: %q", ep)
	}
	for _, bad := range []string{"192.168.1.120:51900", "http://192.168.1.120", "a/b"} {
		cb := exampleConfig(t)
		cb["pair_host"] = bad
		if _, _, err := parseConfig(encode(t, cb)); err == nil || !strings.HasPrefix(err.Error(), ErrorBadConfig+": ") {
			t.Errorf("pair_host %q: %v", bad, err)
		}
	}
	c := exampleConfig(t)
	delete(c, "options")
	delete(c, "pair_host")
	cfg, o, err := parseConfig(encode(t, c))
	if err != nil || o.PathMode != "" || o.LogLevel != engine.LevelInfo {
		t.Fatalf("no options: %+v %v", o, err)
	}
	if ep, _ := engine.ChooseEndpoint(cfg, ""); ep != "192.168.1.118:51900" {
		t.Fatalf("without pair_host the first endpoint, got %q", ep)
	}
}
