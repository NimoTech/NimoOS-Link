package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/NimoTech/NimoOS-Link/protocol"
)

// fallbackNAS is a TLS listener playing the NAS's remote entry: it offers protos,
// and on the fallback protocol reads the credential, answers status, then
// echoes frames back.
func fallbackNAS(t *testing.T, protos []string, status byte) (remoteURL string, creds chan string, pool *x509.CertPool) {
	t.Helper()
	h := httptest.NewUnstartedServer(nil)
	h.StartTLS() // only for its certificate
	cert := h.TLS.Certificates[0]
	pool = x509.NewCertPool()
	pool.AddCert(h.Certificate())
	h.Close()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: protos})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	creds = make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, protocol.MaxFrame)
				cred, err := protocol.ReadFrame(c, buf)
				if err != nil {
					return
				}
				creds <- string(cred)
				if protocol.WriteFrame(c, []byte{status}) != nil || status != protocol.FallbackOK {
					return
				}
				for {
					p, err := protocol.ReadFrame(c, buf)
					if err != nil || protocol.WriteFrame(c, p) != nil {
						return
					}
				}
			}(c)
		}
	}()
	return "https://" + ln.Addr().String(), creds, pool
}

func fallbackConfig(t *testing.T) Config {
	c := testConfig(t)
	c.DeviceToken = NewSecret("PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP")
	return c
}

type delivered struct {
	mu  sync.Mutex
	got [][]byte
}

func (d *delivered) DeliverRelay(p []byte) {
	d.mu.Lock()
	d.got = append(d.got, append([]byte(nil), p...))
	d.mu.Unlock()
}

func (d *delivered) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.got)
}

func TestDialFallback(t *testing.T) {
	c := fallbackConfig(t)
	var creds chan string
	var pool *x509.CertPool
	c.RemoteURL, creds, pool = fallbackNAS(t, []string{protocol.FallbackALPN}, protocol.FallbackOK)
	fc, err := DialFallback(context.Background(), c, nil, pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	if got := <-creds; got != c.DeviceToken.Reveal() {
		t.Fatalf("NAS got credential %q", got)
	}
	if fc.host != "127.0.0.1" {
		t.Fatalf("host %q", fc.host)
	}
	d := &delivered{}
	go fc.Run(d)
	pkt := bytes.Repeat([]byte{4}, 148)
	if err := protocol.WriteFrame(fc, pkt); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && d.count() == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if d.count() != 1 || !bytes.Equal(d.got[0], pkt) {
		t.Fatalf("delivered %d packets", d.count())
	}
}

func TestDialFallbackRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		protos []string
		status byte
		want   error
	}{
		{"removed", []string{protocol.FallbackALPN}, protocol.FallbackInvalid, &RepairError{Code: "RELAY_STATUS_1"}},
		{"unavailable", []string{protocol.FallbackALPN}, protocol.FallbackUnavailable, errFallbackUnavailable},
		{"older NAS", []string{"http/1.1"}, protocol.FallbackOK, errFallbackUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fallbackConfig(t)
			var pool *x509.CertPool
			c.RemoteURL, _, pool = fallbackNAS(t, tc.protos, tc.status)
			_, err := DialFallback(context.Background(), c, nil, pool, nil)
			if re, ok := tc.want.(*RepairError); ok {
				var got *RepairError
				if !errors.As(err, &got) || *got != *re || !errors.Is(err, ErrDeviceRemoved) {
					t.Fatalf("got %v (%#v), want %#v", err, got, re)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// A NAS whose certificate does not verify gets nothing: not the credential.
func TestDialFallbackChecksTheCertificate(t *testing.T) {
	c := fallbackConfig(t)
	var creds chan string
	c.RemoteURL, creds, _ = fallbackNAS(t, []string{protocol.FallbackALPN}, protocol.FallbackOK)
	if _, err := DialFallback(context.Background(), c, nil, x509.NewCertPool(), nil); err == nil {
		t.Fatal("dialed a NAS with an untrusted certificate")
	}
	select {
	case got := <-creds:
		t.Fatalf("the credential was sent: %q", got)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestFallbackAddr(t *testing.T) {
	for in, want := range map[string]string{
		"https://k7f3x2ab2m.relay-test.nimotech.ai":       "k7f3x2ab2m.relay-test.nimotech.ai:443",
		"https://k7f3x2ab2m.relay-test.nimotech.ai/":      "k7f3x2ab2m.relay-test.nimotech.ai:443",
		"https://k7f3x2ab2m.relay-test.nimotech.ai:8443/": "k7f3x2ab2m.relay-test.nimotech.ai:8443",
	} {
		if _, got, err := fallbackAddr(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	if _, _, err := fallbackAddr(""); err == nil {
		t.Error("an empty remote address was accepted")
	}
}

func TestNoRelayWhenAlive(t *testing.T) {
	if relayDue(time.Now(), relayState{}, true) {
		t.Fatal("relay while the current path answers")
	}
}

func TestRelayWhenDead(t *testing.T) {
	now := time.Now()
	if !relayDue(now, relayState{}, false) {
		t.Fatal("no relay with the current path dead")
	}
	if relayDue(now, relayState{conn: &FallbackConn{}}, false) {
		t.Fatal("a second connection while one is open")
	}
	older := relayState{next: now.Add(relayUnsupportedWait)}
	if relayDue(now.Add(59*time.Minute), older, false) || !relayDue(now.Add(relayUnsupportedWait), older, false) {
		t.Fatal("an older NAS is retried within the hour, or never")
	}
}

func TestRelayBackoff(t *testing.T) {
	now := time.Now()
	var s relayState
	var waits []time.Duration
	for i := 0; i < 7; i++ {
		s.failed(now)
		waits = append(waits, s.next.Sub(now))
	}
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i := range want {
		if waits[i] != want[i]*time.Second {
			t.Fatalf("waits %v", waits)
		}
	}
}

// A connection that ends after the tunnel left it is no failure (design
// §3.5: failed is a dial or TLS that failed): the relay shows unused, and
// the next one is dialed as soon as it is needed. One lost under the tunnel
// waits its backoff, which starts again at 1 s after one that worked for a
// while.
func TestRelayLost(t *testing.T) {
	now := time.Now()
	s := relayState{conn: &FallbackConn{}, left: now.Add(-3 * time.Second), backoff: 4 * time.Second}
	if got := s.lost(now, now.Add(-10*time.Second), false); got != RelayNone {
		t.Fatalf("ended unused: %q", got)
	}
	if s.conn != nil || s.backoff != 4*time.Second || !relayDue(now, s, false) {
		t.Fatalf("ended unused: %+v", s)
	}
	s = relayState{conn: &FallbackConn{}, backoff: 4 * time.Second}
	if got := s.lost(now, now.Add(-10*time.Second), true); got != RelayFailed {
		t.Fatalf("lost on it: %q", got)
	}
	if s.conn != nil || !s.next.Equal(now.Add(4*time.Second)) {
		t.Fatalf("lost on it: %+v", s)
	}
	s = relayState{conn: &FallbackConn{}, backoff: 4 * time.Second}
	s.lost(now, now.Add(-relayKeep), true)
	if !s.next.Equal(now.Add(time.Second)) {
		t.Fatalf("lost after working for %s: next in %s", relayKeep, s.next.Sub(now))
	}
}

func TestRelayCloseAfter30s(t *testing.T) {
	left := time.Now()
	s := relayState{conn: &FallbackConn{}, left: left}
	if relayCloseDue(left.Add(29*time.Second), s, false) {
		t.Fatal("closed after 29 s")
	}
	if !relayCloseDue(left.Add(30*time.Second), s, false) {
		t.Fatal("still open after 30 s")
	}
	if relayCloseDue(left.Add(time.Hour), s, true) {
		t.Fatal("closed while the tunnel is on it")
	}
	if relayCloseDue(left.Add(time.Hour), relayState{conn: &FallbackConn{}}, false) {
		t.Fatal("closed without having left it")
	}
}
