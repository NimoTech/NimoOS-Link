package nimolink

import (
	"fmt"
	"testing"
	"time"
)

// The queue holds at most dispatchMax; when full, the oldest log lines go,
// never a status or an event, and the order stays.
func TestDispatchDropsOldestLogsOnly(t *testing.T) {
	h := newHost()
	gate := make(chan struct{})
	h.onEvent = func(e *Event) {
		if e.Kind == "hold" {
			<-gate
		}
	}
	d := newDispatcher(h)
	d.event(&Event{Kind: "hold"})
	time.Sleep(50 * time.Millisecond) // the dispatcher is in OnEvent
	for i := 0; i < 400; i++ {
		d.log(LogInfo, fmt.Sprintf("line %d", i))
		if i%100 == 0 {
			d.status(&Status{State: StateEstablishing, Problem: fmt.Sprint(i)})
			d.event(&Event{Kind: KindWarning, Message: fmt.Sprint(i)})
		}
	}
	close(gate)
	d.close()
	d.wait()
	ss, es := h.snapshot()
	if len(ss) != 4 || len(es) != 5 {
		t.Fatalf("%d statuses, %d events: none may be dropped", len(ss), len(es))
	}
	for i, s := range ss {
		if s.Problem != fmt.Sprint(i*100) {
			t.Fatalf("statuses out of order: %+v", ss)
		}
	}
	h.mu.Lock()
	logs := append([]string(nil), h.logs...)
	h.mu.Unlock()
	if len(logs) > dispatchMax || len(logs) < dispatchMax-len(ss)-len(es) {
		t.Fatalf("%d log lines delivered, want about %d", len(logs), dispatchMax)
	}
	if logs[len(logs)-1] != "line 399" {
		t.Fatalf("the newest lines are kept: last %q", logs[len(logs)-1])
	}
	for i := 1; i < len(logs); i++ {
		var a, b int
		fmt.Sscanf(logs[i-1], "line %d", &a)
		fmt.Sscanf(logs[i], "line %d", &b)
		if b <= a {
			t.Fatalf("log lines out of order: %q then %q", logs[i-1], logs[i])
		}
	}
	// After close nothing more is queued.
	d.log(LogInfo, "late")
	time.Sleep(50 * time.Millisecond)
	h.mu.Lock()
	n := len(h.logs)
	h.mu.Unlock()
	if n != len(logs) {
		t.Fatal("a line after close was delivered")
	}
}
