package nimolink

import (
	"os"
	"strings"
	"testing"
)

func TestOpenTUNBadFD(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "fd")
	if err != nil {
		t.Fatal(err)
	}
	closed := int(f.Fd())
	f.Close()
	for _, fd := range []int{-1, closed} {
		dev, err := openTUN(fd, 1280)
		if err == nil || !strings.HasPrefix(err.Error(), ErrorBadTUN+": ") {
			if dev != nil {
				dev.Close()
			}
			t.Errorf("fd %d: %v", fd, err)
		}
	}
}
