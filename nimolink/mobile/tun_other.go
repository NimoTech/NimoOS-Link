//go:build !darwin && !linux

package nimolink

import (
	"fmt"

	"golang.zx2c4.com/wireguard/tun"
)

// openTUN: the library runs on iOS and Android (and Linux and macOS for
// tests) only.
func openTUN(fd int, mtu int) (tun.Device, error) {
	return nil, fmt.Errorf(ErrorBadTUN + ": not supported on this system")
}
