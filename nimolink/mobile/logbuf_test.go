package nimolink

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/internal/fakenas"
)

func TestDiagnosticsCapped(t *testing.T) {
	tn := NewTunnel(newHost())
	line := strings.Repeat("x", 100)
	for i := 0; i < (1<<20)/len(line); i++ {
		tn.logf(LogDebug, fmt.Sprintf("line %06d %s", i, line))
	}
	last := fmt.Sprintf("line %06d", (1<<20)/len(line)-1)
	d := tn.Diagnostics()
	if len(d) > 256*1024 {
		t.Fatalf("%d bytes", len(d))
	}
	if !strings.Contains(d, last) || strings.Contains(d, "line 000000 ") {
		t.Fatal("the newest lines are kept, the oldest go")
	}
	for _, l := range strings.Split(strings.TrimSuffix(d, "\n"), "\n") {
		if !strings.Contains(l, " line ") || !strings.HasSuffix(l, line) {
			t.Fatalf("only whole lines: %q", l)
		}
		if _, err := time.Parse("2006-01-02T15:04:05.000Z07:00", strings.Fields(l)[0]); err != nil {
			t.Fatalf("no millisecond time stamp: %q", l)
		}
	}
	// One line longer than the whole buffer is cut, not kept whole.
	tn.logf(LogInfo, strings.Repeat("y", 300*1024))
	if d := tn.Diagnostics(); len(d) > 256*1024 {
		t.Fatalf("%d bytes after a huge line", len(d))
	}
}

func TestWireGuardLogFilter(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	r := start(t, nas, h, away, nil) // log_level debug
	h.waitStatus(t, 10*time.Second, "ready", ready)
	wl := r.tn.wgLogger()
	wl.Verbosef("UAPI: Updating private_key=%s", "c2VjcmV0")
	wl.Errorf("handshake private_key %s", "c2VjcmV0")
	wl.Verbosef("probe %d", 1)
	h.waitFor(t, 5*time.Second, "the probe line", func([]Status, []Event) bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, l := range h.logs {
			if strings.Contains(l, "probe 1") {
				return true
			}
		}
		return false
	})
	h.mu.Lock()
	logs := strings.Join(h.logs, "\n")
	h.mu.Unlock()
	if strings.Contains(logs, "private_key") || strings.Contains(r.tn.Diagnostics(), "private_key") {
		t.Fatal("a line with private_key got through")
	}
	if !strings.Contains(r.tn.Diagnostics(), "probe 1") {
		t.Fatal("wireguard-go's lines reach the diagnostics")
	}
}

func TestMemoryLine(t *testing.T) {
	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	tick := make(chan time.Time, 1)
	startHooks(t, NewTunnel(h), nas, away, nil, testHooks{memTick: tick})
	h.waitStatus(t, 10*time.Second, "ready", ready)
	tick <- time.Now().Add(30 * time.Second)
	h.waitFor(t, 5*time.Second, "a mem: line", func([]Status, []Event) bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, l := range h.logs {
			var total, heap, g int64
			if n, _ := fmt.Sscanf(l, "mem: total=%d heap=%d goroutines=%d", &total, &heap, &g); n == 3 && total > 0 && heap > 0 && g > 0 {
				return true
			}
		}
		return false
	})
}
