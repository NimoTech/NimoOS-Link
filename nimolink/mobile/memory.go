package nimolink

import (
	"context"
	"fmt"
	"runtime"
	"runtime/metrics"
	"time"
)

// memEvery: how often the log gets a memory line (design §8.3).
const memEvery = 30 * time.Second

// memLine is "mem: total=<bytes> heap=<bytes> goroutines=<n>": all the
// memory the Go runtime holds, the live heap, the goroutines.
func memLine() string {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	val := func(x metrics.Sample) uint64 {
		if x.Value.Kind() == metrics.KindUint64 {
			return x.Value.Uint64()
		}
		return 0
	}
	return fmt.Sprintf("mem: total=%d heap=%d goroutines=%d", val(s[0]), val(s[1]), runtime.NumGoroutine())
}

// memoryLines logs memLine at every tick until ctx ends.
func memoryLines(ctx context.Context, tick <-chan time.Time, log func(string)) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			log(memLine())
		}
	}
}
