//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

// `up` prints what it always printed, whatever else the engine reports:
// each path the tunnel moves onto (also for `status`), the events that need
// the user, and the lines meant for people.
func TestCLIHooksPrintAsBefore(t *testing.T) {
	old := pathFile
	pathFile = filepath.Join(t.TempDir(), "nimolink.path")
	defer func() { pathFile = old }()
	start := engine.Path{Type: "endpoint", Endpoint: "192.168.1.118:51900"}
	setPath(start)
	var out bytes.Buffer
	h := cliHooks(&out, start)

	// readiness and the relay connection are not printed
	h.OnState(engine.State{Path: start, Ready: true})
	h.OnState(engine.State{Path: start, Relay: engine.RelayConnecting})
	relay := engine.Path{Type: "relay", Endpoint: "k7f3x2ab2m.mynimo.link"}
	t1 := time.Now()
	h.OnState(engine.State{Path: relay, Since: t1})
	h.OnState(engine.State{Path: relay, Since: t1, Ready: true, Relay: engine.RelayOpen})
	// a new connection under the same path: the tunnel moved onto it again
	h.OnState(engine.State{Path: relay, Since: t1.Add(time.Second)})
	if b, _ := os.ReadFile(pathFile); string(b) != "relay k7f3x2ab2m.mynimo.link\n" {
		t.Fatalf("path file %q", b)
	}
	h.OnState(engine.State{Path: engine.Path{Type: "stun", Endpoint: "203.0.113.7:51446"}, Since: t1.Add(2 * time.Second)})

	h.OnEvent(engine.Event{Kind: engine.KindRelayUnsupported, Message: "this NAS does not offer the relay fallback (older NimoOS); trying only direct paths for an hour"})
	h.OnEvent(engine.Event{Kind: engine.KindFirstHandshake, Message: "first handshake"})
	h.OnEvent(engine.Event{Kind: engine.KindRelayUnavailable, Message: "status 2"})
	h.OnEvent(engine.Event{Kind: engine.KindNASKeyChanged, Message: "no direct path yet (connect: the NAS answered with another key than the one paired (reinstalled NAS, or the remote address leads elsewhere): pair again at home); trying again in 10s"})
	h.OnEvent(engine.Event{Kind: engine.KindConnectUnsupported, Message: engine.ErrNoConnect.Error()})
	h.Log(engine.LevelDebug, "not for people")
	h.Log(engine.LevelInfo, "no direct path yet (no address answered: x); trying again in 10s")
	h.OnEvent(engine.Event{Kind: engine.KindRepairRequired, Code: "CLIENT_INVALID", Fatal: true, Message: engine.ErrDeviceRemoved.Error()})

	want := "path: relay k7f3x2ab2m.mynimo.link\n" +
		"path: relay k7f3x2ab2m.mynimo.link\n" +
		"path: stun 203.0.113.7:51446\n" +
		"this NAS does not offer the relay fallback (older NimoOS); trying only direct paths for an hour\n" +
		"no direct path yet (connect: the NAS answered with another key than the one paired (reinstalled NAS, or the remote address leads elsewhere): pair again at home); trying again in 10s\n" +
		"this NAS does not offer direct connections from outside yet (older NimoOS)\n" +
		"no direct path yet (no address answered: x); trying again in 10s\n" +
		"this device was removed from the NAS: pair it again at home\n"
	if out.String() != want {
		t.Fatalf("printed:\n%s\nwant:\n%s", out.String(), want)
	}
	if b, _ := os.ReadFile(pathFile); string(b) != "stun 203.0.113.7:51446\n" {
		t.Fatalf("path file %q", b)
	}
}
