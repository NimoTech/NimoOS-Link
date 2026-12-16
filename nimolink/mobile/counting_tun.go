package nimolink

import (
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

// countingTUN counts the bytes of the apps' packets through the tunnel
// device (Status.AppRxBytes, AppTxBytes): WireGuard's own counters include
// its handshakes and keepalives, which never pass the device.
type countingTUN struct {
	tun.Device
	rx atomic.Int64 // written to the device: for the apps
	tx atomic.Int64 // read from it: from the apps
}

func (c *countingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := c.Device.Read(bufs, sizes, offset)
	var sum int64
	for i := 0; i < n && i < len(sizes); i++ {
		sum += int64(sizes[i])
	}
	c.tx.Add(sum)
	return n, err
}

func (c *countingTUN) Write(bufs [][]byte, offset int) (int, error) {
	n, err := c.Device.Write(bufs, offset)
	var sum int64
	for i := 0; i < n && i < len(bufs); i++ {
		sum += int64(len(bufs[i]) - offset)
	}
	c.rx.Add(sum)
	return n, err
}
