//go:build linux

package main

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
	nimolink "github.com/NimoTech/NimoOS-Link/nimolink/mobile"
)

// A pairing as `nimolink pair` saves it makes a configuration the library takes.
func TestLibraryConfig(t *testing.T) {
	priv, _, _ := engine.NewKeyPair()
	_, nasPub, _ := engine.NewKeyPair()
	p := pairing{NAS: "http://10.199.0.1", DeviceID: 7, DeviceToken: "tok-x", PrivateKey: priv, NASPublicKey: nasPub,
		NASAddress: "100.91.200.1", ClientAddress: "100.91.200.7", Subnet: "100.91.200.0/24", Port: 51900,
		Endpoints: []string{"10.199.0.1:51900"}, RemoteURL: "https://k7f3x2ab2m.mynimo.link", Keepalive: 25, MTU: 1280,
		STUNServer: "10.199.0.9:3478"}
	for _, trace := range []bool{false, true} {
		cfg, err := libraryConfig(p, trace)
		if err != nil {
			t.Fatal(err)
		}
		if err := nimolink.CheckConfig(cfg); err != nil {
			t.Fatalf("%v\n%s", err, cfg)
		}
		if !strings.Contains(cfg, `"pair_host":"10.199.0.1"`) {
			t.Fatalf("pair_host is the host only: %s", cfg)
		}
	}
}

// The lines netns.sh looks for in `status`.
func TestStatusLine(t *testing.T) {
	now := time.Now()
	hs := now.Add(-3 * time.Second).UnixMilli()
	for _, c := range []struct {
		s    nimolink.Status
		want string
	}{
		{nimolink.Status{Path: nimolink.PathRelay, Endpoint: "k7f3x2ab2m.mynimo.link", LastHandshakeMs: hs, RxBytes: 1, TxBytes: 2}, `^over the relay, handshake 3s ago, received 1 bytes, sent 2 bytes$`},
		{nimolink.Status{Path: nimolink.PathSTUN, Endpoint: "10.199.0.1:51900", LastHandshakeMs: hs}, `^direct to 10\.199\.0\.[0-9]*:51900,`},
		{nimolink.Status{Path: nimolink.PathEndpoint, Endpoint: "10.199.0.1:51900"}, `^no handshake yet with 10\.199\.0\.1:51900`},
		{nimolink.Status{Path: nimolink.PathLAN, Endpoint: "10.199.0.1:51900", LastHandshakeMs: now.Add(-4 * time.Minute).UnixMilli()}, `^stale: last handshake 4m0s ago`},
	} {
		if got := statusLine(c.s, now); !regexp.MustCompile(c.want).MatchString(got) {
			t.Errorf("%+v: %q, want %s", c.s, got, c.want)
		}
	}
}
