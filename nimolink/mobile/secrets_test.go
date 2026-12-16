package nimolink

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/internal/fakenas"
)

// Sentinel credentials (design §7.5).
var (
	sentinelToken = "tok-SENTINEL-0123456789"
	sentinelKey   = base64.StdEncoding.EncodeToString([]byte("SENTINEL-private-key-0123456789!")) // 32 bytes
	sentinelCheck = []byte("SENTINEL-check-key-0123456789ab!")                                    // 32 bytes
)

// secretForms: every way a credential could be written.
func secretForms(t *testing.T) map[string]string {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(sentinelKey)
	if err != nil || len(key) != 32 {
		t.Fatal("sentinel key")
	}
	forms := map[string]string{}
	for name, b := range map[string][]byte{"device token": []byte(sentinelToken), "private key": key, "check key": sentinelCheck} {
		forms[name+" (raw)"] = string(b)
		forms[name+" (base64)"] = base64.RawStdEncoding.EncodeToString(b)
		forms[name+" (base64url)"] = base64.RawURLEncoding.EncodeToString(b)
		forms[name+" (hex)"] = hex.EncodeToString(b)
	}
	return forms
}

func TestNoSecretsAnywhere(t *testing.T) {
	var seen []string // everything the app could see or export
	run := func(o fakenas.Options, what string, until func(h *fakeHost, r *rig)) {
		o.DeviceToken, o.ClientKey, o.CheckKey = sentinelToken, sentinelKey, sentinelCheck
		nas := fakenas.Start(t, o)
		h := newHost()
		r := start(t, nas, h, away, nil) // log_level debug
		until(h, r)
		r.tn.Stop()
		h.waitEvent(t, 5*time.Second, KindStopped)
		time.Sleep(100 * time.Millisecond)
		ss, es := h.snapshot()
		h.mu.Lock()
		seen = append(seen, h.logs...)
		h.mu.Unlock()
		b, _ := json.Marshal(ss)
		c, _ := json.Marshal(es)
		seen = append(seen, string(b), string(c), r.tn.StatusJSON(), r.tn.Diagnostics())
		if !strings.Contains(r.tn.Diagnostics(), "connect") {
			t.Fatalf("%s: the diagnostics have no connect trace: the test sees too little", what)
		}
	}
	readyThenChange := func(h *fakeHost, r *rig) {
		h.waitStatus(t, 10*time.Second, "ready", ready)
		if err := r.tn.NetworkChanged(`{"kind":"cellular","addresses":[{"addr":"198.51.100.7/24"}]}`); err != nil {
			t.Fatal(err)
		}
		h.waitStatus(t, 5*time.Second, "ready again", ready)
	}
	run(fakenas.Options{}, "connect ok", readyThenChange)
	run(fakenas.Options{NoUDP: true}, "relay 0", func(h *fakeHost, r *rig) {
		h.waitStatus(t, 10*time.Second, "ready on the relay", func(s Status) bool { return ready(s) && s.Path == PathRelay })
	})
	repaired := func(h *fakeHost, _ *rig) { h.waitEvent(t, 10*time.Second, KindStopped) }
	run(fakenas.Options{NoUDP: true, ConnectStatus: 401, ConnectCode: "CLIENT_INVALID"}, "connect 401", repaired)
	run(fakenas.Options{NoUDP: true, RelayStatus: 1}, "relay 1", repaired)
	run(fakenas.Options{NoUDP: true, RelayStatus: 2}, "relay 2", func(h *fakeHost, _ *rig) { h.waitEvent(t, 10*time.Second, KindRelayUnavailable) })

	// A configuration that is refused says why, not what it holds.
	bad := exampleConfig(t)
	bad["private_key"] = sentinelKey
	bad["pairing"].(map[string]interface{})["device_token"] = sentinelToken
	bad["pairing"].(map[string]interface{})["subnet"] = "10.0.0.0/8"
	if err := CheckConfig(encode(t, bad)); err != nil {
		seen = append(seen, err.Error())
	}

	all := strings.Join(seen, "\n")
	lower := strings.ToLower(all)
	for name, form := range secretForms(t) {
		hay := all
		if strings.HasSuffix(name, "(hex)") {
			hay = lower
		}
		if strings.Contains(hay, form) {
			i := strings.Index(hay, form)
			t.Errorf("%s found: …%s…", name, hay[max(0, i-80):min(len(hay), i+len(form)+20)])
		}
	}
}
