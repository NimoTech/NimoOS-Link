package nimolink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

// errProtect: the system would not keep a socket out of the VPN (Android:
// VpnService.protect returned false).
var errProtect = errors.New(ErrorProtectFailed + ": the system would not keep the tunnel's socket out of the VPN")

// hostCalls knows which goroutines are inside Host.Protect or Host.Resolve:
// Stop from inside one of those calls must not wait for the run that made
// it; Stop from anywhere else waits. A call from Java or Swift back into Go
// (gomobile, cgo) runs on the goroutine that made the call out, so "inside"
// is "on that goroutine".
type hostCalls struct {
	mu sync.Mutex
	in map[uint64]int // goroutine → calls under way on it
}

func (c *hostCalls) enter() uint64 {
	id := goid()
	c.mu.Lock()
	if c.in == nil {
		c.in = map[uint64]int{}
	}
	c.in[id]++
	c.mu.Unlock()
	return id
}

func (c *hostCalls) leave(id uint64) {
	c.mu.Lock()
	if c.in[id]--; c.in[id] <= 0 {
		delete(c.in, id)
	}
	c.mu.Unlock()
}

func (c *hostCalls) protect(h Host, fd int) bool {
	defer c.leave(c.enter())
	return h.Protect(fd)
}

func (c *hostCalls) resolve(h Host, name string) string {
	defer c.leave(c.enter())
	return h.Resolve(name)
}

// inside: is this goroutine inside Host.Protect or Host.Resolve?
func (c *hostCalls) inside() bool {
	id := goid()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.in[id] > 0
}

// goid is the running goroutine's number, from its stack's first line
// ("goroutine 18 [running]:").
func goid() uint64 {
	var buf [64]byte
	s := strings.TrimPrefix(string(buf[:runtime.Stack(buf[:], false)]), "goroutine ")
	if i := strings.IndexByte(s, ' '); i > 0 {
		s = s[:i]
	}
	id, _ := strconv.ParseUint(s, 10, 64)
	return id
}

// protectBind protects WireGuard's sockets each time they are opened (at
// Start and on every network change), before anything is sent on them. It
// protects what the inner Bind shows (conn.PeekLookAtSocketFd: Android's
// StdNetBind); a socket it does not have (no IPv6) is skipped. Refused:
// the sockets are closed again, nothing was sent, and fail is told.
type protectBind struct {
	conn.Bind
	host  Host
	calls *hostCalls
	fail  func(error)
}

func (b *protectBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	peek, ok := b.Bind.(conn.PeekLookAtSocketFd)
	if !ok {
		return fns, actual, nil
	}
	for _, get := range []func() (int, error){peek.PeekLookAtSocketFd4, peek.PeekLookAtSocketFd6} {
		fd, err := get()
		if err != nil {
			continue
		}
		if !b.calls.protect(b.host, fd) {
			b.Bind.Close()
			b.fail(errProtect)
			return nil, 0, errProtect
		}
	}
	return fns, actual, nil
}

// protectedDial is the engine's Dial: names through resolve, every socket
// protected before it connects. A refusal is told to fail.
func protectedDial(host Host, calls *hostCalls, resolve func(context.Context, string) ([]netip.Addr, error), fail func(error)) engine.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(name); err == nil {
			ips = []netip.Addr{ip}
		} else if ips, err = resolve(ctx, name); err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		} else if len(ips) == 0 {
			return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no address", Name: name, IsNotFound: true}}
		}
		d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			ok := false
			if err := c.Control(func(fd uintptr) { ok = calls.protect(host, int(fd)) }); err != nil {
				return err
			}
			if !ok {
				return errProtect
			}
			return nil
		}}
		var last error
		for i, ip := range ips {
			actx, cancel := attemptContext(ctx, len(ips)-i)
			c, err := d.DialContext(actx, network, net.JoinHostPort(ip.String(), port))
			cancel()
			if err == nil {
				return c, nil
			}
			if errors.Is(err, errProtect) {
				fail(errProtect)
				return nil, err
			}
			last = err
		}
		return nil, last
	}
}

// dialShareMin: an address gets at least this long when the time left is
// shared out (Go's dialer has the same floor).
const dialShareMin = 2 * time.Second

// attemptContext is one address's time out of what is left of ctx's: an
// equal share for each address still to try, so one that never answers
// does not use up the others' time (as net.Dialer does with a name).
func attemptContext(ctx context.Context, left int) (context.Context, context.CancelFunc) {
	dl, ok := ctx.Deadline()
	if !ok || left <= 1 {
		return ctx, func() {}
	}
	remaining := time.Until(dl)
	share := remaining / time.Duration(left)
	if share < dialShareMin {
		share = dialShareMin
	}
	if share >= remaining {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, share)
}

// hostResolve looks names up through Host.Resolve (comma-separated
// addresses); "" from it means the system's resolver.
func hostResolve(host Host, calls *hostCalls) func(context.Context, string) ([]netip.Addr, error) {
	return func(ctx context.Context, name string) ([]netip.Addr, error) {
		if got := strings.TrimSpace(calls.resolve(host, name)); got != "" {
			var out []netip.Addr
			for _, f := range strings.Split(got, ",") {
				if a, err := netip.ParseAddr(strings.TrimSpace(f)); err == nil {
					out = append(out, a.Unmap())
				}
			}
			if len(out) == 0 {
				return nil, &net.DNSError{Err: fmt.Sprintf("the app's resolver answered %q", got), Name: name, IsNotFound: true}
			}
			return ipv4First(out), nil
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			return nil, err
		}
		for i := range addrs {
			addrs[i] = addrs[i].Unmap()
		}
		return ipv4First(addrs), nil
	}
}

func ipv4First(in []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, a := range in {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...)
}

// userAgent is what the library calls itself to the NAS.
func userAgent(goos string) string { return fmt.Sprintf("nimolink-mobile/%s (%s)", version, goos) }
