//go:build linux

package nimolink

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fullListener listens on addr:port with a queue that is already full: the
// kernel drops new SYNs, so a dial there hangs (an address that never
// answers).
func fullListener(t *testing.T, addr [4]byte, port int) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: addr}); err != nil {
		t.Skipf("bind %v:%d: %v", addr, port, err)
	}
	if err := unix.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	ap := net.JoinHostPort(netip.AddrFrom4(addr).String(), strconv.Itoa(port))
	for i := 0; i < 2; i++ { // fill the queue; never accepted
		if c, err := net.DialTimeout("tcp", ap, 300*time.Millisecond); err == nil {
			t.Cleanup(func() { c.Close() })
		}
	}
	if c, err := net.DialTimeout("tcp", ap, 300*time.Millisecond); err == nil {
		c.Close()
		t.Skip("the kernel took a connection past a full queue")
	}
}

// A first address that never answers leaves the next one its share of the
// time, as Go's own dialer does with a name's addresses.
func TestDialLeavesTimeForTheNextAddress(t *testing.T) {
	ok, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ok.Close()
	go func() {
		for {
			c, err := ok.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	port := ok.Addr().(*net.TCPAddr).Port
	fullListener(t, [4]byte{127, 0, 0, 2}, port)
	dial := protectedDial(newHost(), &hostCalls{}, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}, nil
	}, func(error) {})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	begin := time.Now()
	c, err := dial(ctx, "tcp", net.JoinHostPort("nas.example", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("the second address got no time (%v): %v", time.Since(begin).Round(time.Millisecond), err)
	}
	c.Close()
}
