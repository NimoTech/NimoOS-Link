//go:build linux

package nimolink

import (
	"fmt"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// openTUN takes the tunnel device from the app's descriptor (Android's
// VpnService, or a Linux TUN in tests). It works on its own copy: the
// original stays the app's. mtu is not used: the device already has the
// MTU the app set (Settings.MTU).
func openTUN(fd int, mtu int) (tun.Device, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf(ErrorBadTUN+": descriptor %d: %v", fd, err)
	}
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return nil, fmt.Errorf(ErrorBadTUN+": descriptor %d: %v", fd, err)
	}
	// Check it is a TUN before wireguard-go wraps it: after that the copy
	// belongs to an *os.File we cannot reach, and closing it here as well
	// could close another descriptor that took the number.
	ifr, err := unix.NewIfreq("")
	if err == nil {
		err = unix.IoctlIfreq(dup, unix.TUNGETIFF, ifr)
	}
	if err != nil {
		unix.Close(dup)
		return nil, fmt.Errorf(ErrorBadTUN+": descriptor %d is not a TUN: %v", fd, err)
	}
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(dup)
	if err != nil {
		// The copy is wireguard-go's *os.File's now; the GC closes it.
		return nil, fmt.Errorf(ErrorBadTUN+": %v", err)
	}
	return dev, nil
}
