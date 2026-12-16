//go:build ios

package nimolink

import "runtime/debug"

// The Network Extension is killed past about 50 MB (design §8): the Go
// runtime collects harder as it nears 24 MiB instead.
func init() { debug.SetMemoryLimit(24 << 20) }
