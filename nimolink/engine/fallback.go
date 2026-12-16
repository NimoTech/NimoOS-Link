package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/NimoTech/NimoOS-Link/protocol"
)

// The relay fallback (PROTOCOL.md §8): when no direct path answers, WireGuard
// travels in frames over TLS to the NAS's remote address, through the relay.

var (
	errFallbackUnsupported = errors.New("this NAS does not offer the relay fallback (older NimoOS); trying only direct paths for an hour")
	errFallbackUnavailable = errors.New("the NAS cannot carry the tunnel over the relay right now")
)

const (
	fallbackTimeout      = 10 * time.Second // dial, handshake and the status frame
	fallbackWriteTimeout = 10 * time.Second
	relayKeep            = 30 * time.Second // keep the connection this long after leaving it
	relayBackoffMin      = time.Second
	relayBackoffMax      = 30 * time.Second
	relayUnsupportedWait = time.Hour
)

// DialFunc opens a connection, as net.Dialer.DialContext does. The phone
// library's protects its socket before connecting.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// FallbackConn is an open fallback connection the NAS accepted.
type FallbackConn struct {
	host   string // the remote address's host, for status
	opened time.Time
	c      *tls.Conn
	wmu    sync.Mutex
}

// fallbackAddr: the remote address's host, and where to dial it (443 unless
// the address names a port).
func fallbackAddr(remote string) (host, addr string, err error) {
	u, err := url.Parse(remote)
	if err != nil || u.Hostname() == "" {
		return "", "", fmt.Errorf("no usable remote address (%q)", remote)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return u.Hostname(), net.JoinHostPort(u.Hostname(), port), nil
}

// DialFallback opens the fallback connection through dial (nil: a plain
// net.Dialer) and presents the device credential. The NAS's certificate must
// chain to roots (nil: the system's). Status 1 is a *RepairError
// (RELAY_STATUS_1); a NAS that does not speak the protocol is
// errFallbackUnsupported.
func DialFallback(ctx context.Context, c Config, dial DialFunc, roots *x509.CertPool, trace io.Writer) (*FallbackConn, error) {
	host, addr, err := fallbackAddr(c.RemoteURL)
	if err != nil {
		return nil, err
	}
	if trace != nil {
		fmt.Fprintf(trace, "fallback: dialing %s\n", addr)
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, fallbackTimeout)
	defer cancel()
	// What tls.Dialer does, with the connection from dial.
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("fallback: %w", err)
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName: host,
		NextProtos: []string{protocol.FallbackALPN},
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		// An older NAS refuses the protocol in the handshake.
		if strings.Contains(err.Error(), "no application protocol") {
			return nil, errFallbackUnsupported
		}
		return nil, fmt.Errorf("fallback: %w", err)
	}
	if tc.ConnectionState().NegotiatedProtocol != protocol.FallbackALPN {
		tc.Close()
		return nil, errFallbackUnsupported
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = tc.SetDeadline(dl)
	}
	// The frames do not watch ctx: when it ends early (a network change),
	// the deadline moves to now.
	unwatch := context.AfterFunc(ctx, func() { _ = tc.SetDeadline(time.Now()) })
	defer unwatch()
	if err := protocol.WriteFrame(tc, []byte(c.DeviceToken.Reveal())); err != nil {
		tc.Close()
		return nil, fmt.Errorf("fallback: %v", err)
	}
	st, err := protocol.ReadFrame(tc, make([]byte, protocol.MaxFrame))
	if err == nil && len(st) != 1 {
		err = errors.New("status frame is not one byte")
	}
	if err != nil {
		tc.Close()
		return nil, fmt.Errorf("fallback: no status from the NAS: %v", err)
	}
	if trace != nil {
		fmt.Fprintf(trace, "fallback: status %d\n", st[0])
	}
	switch st[0] {
	case protocol.FallbackOK:
	case protocol.FallbackInvalid:
		tc.Close()
		return nil, &RepairError{Code: "RELAY_STATUS_1"}
	case protocol.FallbackUnavailable:
		tc.Close()
		return nil, errFallbackUnavailable
	default:
		tc.Close()
		return nil, fmt.Errorf("fallback: unknown status %d", st[0])
	}
	if !unwatch() { // ctx ended just now: the deadline may be passing already
		tc.Close()
		return nil, fmt.Errorf("fallback: %v", ctx.Err())
	}
	_ = tc.SetDeadline(time.Time{})
	return &FallbackConn{host: host, opened: time.Now(), c: tc}, nil
}

// Write sends frames the Bind built; the Bind may call it from several
// goroutines.
func (f *FallbackConn) Write(p []byte) (int, error) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	_ = f.c.SetWriteDeadline(time.Now().Add(fallbackWriteTimeout))
	return f.c.Write(p)
}

// Run hands every frame to WireGuard until the connection fails or is closed.
func (f *FallbackConn) Run(to interface{ DeliverRelay([]byte) }) error {
	buf := make([]byte, protocol.MaxFrame)
	for {
		p, err := protocol.ReadFrame(f.c, buf)
		if err != nil {
			return err
		}
		to.DeliverRelay(p)
	}
}

func (f *FallbackConn) Close() error { return f.c.Close() }

// relayState is what the path loop knows about the fallback.
type relayState struct {
	conn    *FallbackConn // open, or nil
	left    time.Time     // when the tunnel moved from it to a direct path; zero while on it
	next    time.Time     // no new connection before this (backoff, or an older NAS)
	backoff time.Duration
}

// relayDue: open a fallback connection now? Only when the current path does
// not answer, none is open, and nothing says wait.
func relayDue(now time.Time, s relayState, curAlive bool) bool {
	return !curAlive && s.conn == nil && !now.Before(s.next)
}

// relayCloseDue: close the connection kept after moving to a direct path?
func relayCloseDue(now time.Time, s relayState, onRelay bool) bool {
	return s.conn != nil && !onRelay && !s.left.IsZero() && now.Sub(s.left) >= relayKeep
}

// lost: the open connection ended, at now; opened is when it was. onRelay:
// it carried the tunnel. It returns what State.Relay shows. One that ends
// after the tunnel left it (the NAS may close it then) is no failure: the
// relay is unused, and the next connection is dialed as soon as it is due.
func (s *relayState) lost(now, opened time.Time, onRelay bool) string {
	s.conn = nil
	if !onRelay {
		return RelayNone
	}
	if now.Sub(opened) >= relayKeep {
		s.backoff = 0 // it worked for a while: start again at 1 s
	}
	s.failed(now)
	return RelayFailed
}

// failed sets the next attempt after a failed or lost connection: 1 s,
// doubling to 30 s.
func (s *relayState) failed(now time.Time) {
	if s.backoff < relayBackoffMin {
		s.backoff = relayBackoffMin
	}
	s.next = now.Add(s.backoff)
	if s.backoff *= 2; s.backoff > relayBackoffMax {
		s.backoff = relayBackoffMax
	}
}
