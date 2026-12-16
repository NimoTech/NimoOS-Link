package nimolink

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Not a TUN: refused, the app's descriptor left open, the library's copy
// closed.
func TestOpenTUNKeepsOriginal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	before := openFDs(t)
	dev, err := openTUN(int(r.Fd()), 1280)
	if err == nil || !strings.HasPrefix(err.Error(), ErrorBadTUN+": ") {
		if dev != nil {
			dev.Close()
		}
		t.Fatalf("a pipe: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(r.Fd()), &st); err != nil {
		t.Fatalf("the original was closed: %v", err)
	}
	if after := openFDs(t); after != before {
		t.Fatalf("%d descriptors open before, %d after: the copy leaked", before, after)
	}
}

func openFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}
