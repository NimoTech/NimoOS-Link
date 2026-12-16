package engine

import (
	"os/exec"
	"strings"
	"testing"
)

// The engine runs inside the phone apps too: no external commands, no
// wireguard-go control socket, no TUN of its own (design §2.3).
func TestEngineDeps(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 10 {
		t.Fatalf("go list gave too little: %q", out)
	}
	for _, d := range deps {
		switch d {
		case "os/exec", "golang.zx2c4.com/wireguard/ipc", "golang.zx2c4.com/wireguard/tun":
			t.Errorf("the engine depends on %s", d)
		}
	}
}
