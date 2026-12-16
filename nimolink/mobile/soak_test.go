//go:build soak

package nimolink

import (
	"context"
	"io"
	"net/http"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
	"github.com/NimoTech/NimoOS-Link/nimolink/internal/fakenas"
)

// TestSoak looks for leaks (design §8.3, point 1): requests through the
// tunnel for half an hour while the UDP gate flips every SOAK_PHASE_S
// seconds (40), a sample of the runtime's metrics every 10 s. 40 s, not the
// plan's 20: a direct path is dead only after 25 s without packets, so with
// 20 s the path never moves; with 40 it goes to the relay and back each time.
// At the end Go's memory is at most 1.5 times what it was a third of the way
// in (10 minutes), and there are at most 5 goroutines more than at the start.
// Samples are compared at the same point of the cycle: the end of a phase
// with UDP open.
//
//	GOWORK=off go test -p 2 -tags soak -run TestSoak -timeout 40m -v ./mobile/
//
// SOAK_MINUTES shortens it (30).
func TestSoak(t *testing.T) {
	total := 30 * time.Minute
	if m, err := strconv.Atoi(os.Getenv("SOAK_MINUTES")); err == nil && m > 0 {
		total = time.Duration(m) * time.Minute
	}
	phase := 40 * time.Second
	if s, err := strconv.Atoi(os.Getenv("SOAK_PHASE_S")); err == nil && s > 0 {
		phase = time.Duration(s) * time.Second
	}
	const every = 10 * time.Second
	if phase%every != 0 {
		t.Fatalf("SOAK_PHASE_S must be a multiple of %v", every)
	}

	nas := fakenas.Start(t, fakenas.Options{})
	h := newHost()
	var moves atomic.Int64
	var lastPath atomic.Value
	lastPath.Store("")
	h.onStatus = func(s *Status) {
		if s.Path != "" && s.Path != lastPath.Swap(s.Path).(string) {
			moves.Add(1)
		}
	}
	r := start(t, nas, h, away, func(_ *engine.Config, o *options) { o.LogLevel = engine.LevelInfo })
	h.waitStatus(t, 10*time.Second, "ready", ready)
	h.forget.Store(true) // the test's own records would grow

	client := &http.Client{Transport: &http.Transport{DialContext: r.net.DialContext}, Timeout: 5 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	var ok, failed atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			resp, err := client.Get("http://" + fakenas.NASAddress + "/")
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				ok.Add(1)
				time.Sleep(5 * time.Millisecond) // steady, without taking a whole core
			} else {
				failed.Add(1)
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()

	type sample struct {
		at          time.Duration
		total, heap uint64
		goroutines  int
	}
	read := func(at time.Duration) sample {
		m := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/gc/heap/live:bytes"}}
		metrics.Read(m)
		return sample{at, m[0].Value.Uint64(), m[1].Value.Uint64(), runtime.NumGoroutine()}
	}
	per := int(phase / every) // samples per phase
	begin := time.Now()
	tick := time.NewTicker(every)
	var base, mark, last *sample
	blocked := false
	for n := 1; ; n++ {
		<-tick.C
		s := read(time.Since(begin).Round(time.Second))
		t.Logf("%5v total=%d heap=%d goroutines=%d path=%s blocked=%v ok=%d failed=%d moves=%d relay=%d",
			s.at, s.total, s.heap, s.goroutines, lastPath.Load(), blocked, ok.Load(), failed.Load(), moves.Load(), nas.RelayAccepts())
		if n%per != 0 {
			continue
		}
		// The end of a phase. Open ones after a whole cycle are compared.
		if !blocked && n >= 3*per {
			switch {
			case base == nil:
				base = &s
			case mark == nil && s.at >= total/3:
				mark = &s
			case s.at >= total:
				last = &s
			}
		}
		if last != nil {
			break
		}
		blocked = !blocked
		nas.BlockUDP(blocked)
	}
	tick.Stop()
	cancel()
	wg.Wait()
	t.Logf("start %+v; a third in %+v; end %+v", *base, *mark, *last)
	t.Logf("requests ok %d, failed %d; path moves %d; relay connections %d", ok.Load(), failed.Load(), moves.Load(), nas.RelayAccepts())
	if ok.Load() == 0 {
		t.Fatal("no request went through")
	}
	if float64(last.total) > 1.5*float64(mark.total) {
		t.Errorf("Go's memory grew from %d to %d bytes", mark.total, last.total)
	}
	if last.goroutines > base.goroutines+5 {
		t.Errorf("goroutines went from %d to %d", base.goroutines, last.goroutines)
	}
}
