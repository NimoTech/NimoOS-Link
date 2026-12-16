//go:build darwin

package nimolink

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// openTUN takes the tunnel device from the Network Extension's utun
// descriptor. It works on its own copy: the original stays the app's. mtu
// is not used: the system set the MTU (NEPacketTunnelNetworkSettings).
func openTUN(fd int, mtu int) (tun.Device, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf(ErrorBadTUN+": descriptor %d: %v", fd, err)
	}
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return nil, fmt.Errorf(ErrorBadTUN+": descriptor %d: %v", fd, err)
	}
	f := os.NewFile(uintptr(dup), "/dev/tun")
	dev, err := tun.CreateTUNFromFile(f, 0)
	if err != nil {
		f.Close() // wireguard-go may have closed it already; then this does nothing
		return nil, fmt.Errorf(ErrorBadTUN+": %v", err)
	}
	return dev, nil
}
