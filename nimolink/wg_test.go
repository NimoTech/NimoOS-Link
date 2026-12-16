package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	priv, _, err := engine.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, nasPub, _ := engine.NewKeyPair()
	return Config{NAS: "http://192.168.1.118", DeviceToken: "TOKEN", PrivateKey: priv, NASPublicKey: nasPub, NASAddress: "100.64.7.1",
		ClientAddress: "100.64.7.5", Subnet: "100.64.7.0/24", Port: 51900, Endpoints: []string{"10.0.0.5:51900"}, Keepalive: 25, MTU: 1280}
}

func TestStatusLine(t *testing.T) {
	// never shaken hands: the zero time, which the status line reports as "no handshake yet"
	st := engine.ParseStatus("public_key=ab\nendpoint=192.168.1.118:51900\nlast_handshake_time_sec=0\nrx_bytes=0\ntx_bytes=148\n\n")
	if !st.LastHandshake.IsZero() || st.Tx != 148 {
		t.Fatalf("%+v", st)
	}
	if got := statusLine(st, time.Unix(1760000100, 0)); !strings.Contains(got, "no handshake yet") {
		t.Fatalf("status line %q", got)
	}
	st.LastHandshake = time.Unix(1760000000, 0)
	if got := statusLine(st, time.Unix(1760000042, 0)); !strings.Contains(got, "direct") || !strings.Contains(got, "42s ago") || !strings.Contains(got, "192.168.1.118:51900") {
		t.Fatalf("status line %q", got)
	}
	relayed := st
	relayed.Endpoint = "127.77.0.1:9"
	if got := statusLine(relayed, time.Unix(1760000042, 0)); !strings.HasPrefix(got, "over the relay") || strings.Contains(got, "127.77") {
		t.Fatalf("status line on the relay %q", got)
	}
	// a handshake older than three minutes is a dead tunnel, and is called that
	if got := statusLine(st, time.Unix(1760000000+600, 0)); !strings.Contains(got, "stale") {
		t.Fatalf("stale: %q", got)
	}
}

func TestReportHandshake(t *testing.T) {
	var shaken atomic.Bool
	status := func() engine.TunnelStatus {
		st := engine.TunnelStatus{Endpoint: "127.77.0.1:9"}
		if shaken.Load() {
			st.LastHandshake = time.Now()
		}
		return st
	}
	run := func(done chan struct{}) (*bytes.Buffer, chan struct{}) {
		var out bytes.Buffer
		ended := make(chan struct{})
		go func() {
			reportHandshake(&out, "100.64.7.1", 50*time.Millisecond, 5*time.Millisecond, status, done)
			close(ended)
		}()
		return &out, ended
	}

	// in time: connected, and nothing else
	shaken.Store(true)
	out, ended := run(make(chan struct{}))
	<-ended
	if out.String() != "connected: open http://100.64.7.1/\n" {
		t.Fatalf("in time: %q", out.String())
	}

	// late: the status line at the deadline, then connected once it comes
	shaken.Store(false)
	out, ended = run(make(chan struct{}))
	time.Sleep(120 * time.Millisecond)
	shaken.Store(true)
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("a late handshake was not reported")
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "no handshake yet") ||
		!strings.HasPrefix(lines[1], "connected after ") || !strings.HasSuffix(lines[1], ": open http://100.64.7.1/") {
		t.Fatalf("late: %q", out.String())
	}

	// never: the status line once, and it stops with the tunnel
	shaken.Store(false)
	done := make(chan struct{})
	out, ended = run(done)
	time.Sleep(120 * time.Millisecond)
	close(done)
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("did not stop with the tunnel")
	}
	if !strings.HasPrefix(out.String(), "no handshake yet") || strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("never: %q", out.String())
	}
}

func TestClassifyControlErr(t *testing.T) {
	if got := classifyControlErr(&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ENOENT}}); got != errTunnelDown {
		t.Errorf("not-exist: %v", got)
	}
	if got := classifyControlErr(&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.EACCES}}); got != errNeedRoot {
		t.Errorf("permission: %v", got)
	}
	if got := classifyControlErr(&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}); got != errTunnelDown {
		t.Errorf("refused: %v", got)
	}
	if got := classifyControlErr(syscall.ESRCH); got != errTunnelDown {
		t.Errorf("no such process: %v", got)
	}
	other := errors.New("boom")
	if got := classifyControlErr(other); got != other {
		t.Errorf("other: %v", got)
	}
}

func TestDecideDown(t *testing.T) {
	const own = "/usr/local/bin/nimolink"
	enoent := &os.PathError{Op: "readlink", Path: "/proc/4242/exe", Err: syscall.ENOENT}
	cases := []struct {
		name    string
		pidText string
		exe     string
		exeErr  error
		pid     int
		want    downOutcome
	}{
		{"this program", "4242\n", own, nil, 4242, downSignal},
		{"other program", "4242", "/usr/bin/sshd", nil, 4242, downForeign},
		{"program deleted", "4242", own + " (deleted)", nil, 4242, downForeign},
		{"no such process", "4242", "", enoent, 0, downStale},
		{"unreadable exe, not ENOENT", "4242", "", syscall.EIO, 4242, downForeign},
		{"garbage", "abc", own, nil, 0, downStale},
		{"empty", "", own, nil, 0, downStale},
		{"pid 1", "1", own, nil, 0, downStale},
		{"negative", "-5", own, nil, 0, downStale},
	}
	for _, tc := range cases {
		pid, got := decideDown(tc.pidText, tc.exe, tc.exeErr, own)
		if got != tc.want || pid != tc.pid {
			t.Errorf("%s: got (%d, %v), want (%d, %v)", tc.name, pid, got, tc.pid, tc.want)
		}
	}
}
