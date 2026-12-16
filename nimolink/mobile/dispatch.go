package nimolink

import "sync"

// dispatchMax: the dispatcher's queue holds at most this many items; when
// full, the oldest log line goes. Statuses and events are never dropped
// (there are few), so the queue can only run past this with them.
const dispatchMax = 256

// item is one call to the host: a status, an event or a log line.
type item struct {
	status *Status
	event  *Event
	level  int
	line   string
}

func (it item) isLog() bool { return it.status == nil && it.event == nil }

// dispatcher calls Host.OnStatus, OnEvent and Log one at a time, in order,
// from its own goroutine (design §3.8). Queuing never waits, so the library
// never waits on the app: the app may call Stop from a callback.
type dispatcher struct {
	host Host
	wake chan struct{}
	done chan struct{}

	mu     sync.Mutex
	q      []item
	closed bool
}

func newDispatcher(h Host) *dispatcher {
	d := &dispatcher{host: h, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go d.loop()
	return d
}

func (d *dispatcher) status(s *Status)           { d.push(item{status: s}) }
func (d *dispatcher) event(e *Event)             { d.push(item{event: e}) }
func (d *dispatcher) log(level int, line string) { d.push(item{level: level, line: line}) }

func (d *dispatcher) push(it item) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	if it.isLog() && len(d.q) >= dispatchMax {
		i := 0
		for i < len(d.q) && !d.q[i].isLog() {
			i++
		}
		if i == len(d.q) { // all statuses and events: this line goes
			d.mu.Unlock()
			return
		}
		d.q = append(d.q[:i], d.q[i+1:]...)
	}
	d.q = append(d.q, it)
	d.mu.Unlock()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// close: what is queued is still delivered, then the goroutine ends;
// nothing queued after.
func (d *dispatcher) close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// wait returns when the goroutine has ended (after close).
func (d *dispatcher) wait() { <-d.done }

func (d *dispatcher) loop() {
	defer close(d.done)
	for {
		d.mu.Lock()
		if len(d.q) == 0 {
			closed := d.closed
			d.mu.Unlock()
			if closed {
				return
			}
			<-d.wake
			continue
		}
		it := d.q[0]
		d.q[0] = item{}
		d.q = d.q[1:]
		d.mu.Unlock()
		switch {
		case it.status != nil:
			d.host.OnStatus(it.status)
		case it.event != nil:
			d.host.OnEvent(it.event)
		default:
			d.host.Log(it.level, it.line)
		}
	}
}
