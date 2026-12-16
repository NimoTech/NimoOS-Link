package nimolink

import (
	"os/exec"
	"strings"
	"testing"
)

// The library runs inside apps: it starts no processes and opens no
// wireguard-go control socket. wireguard-go's device package imports ipc
// for its error codes; nothing else may.
func TestMobileDeps(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}} {{join .Imports \" \"}}", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 10 {
		t.Fatalf("go list gave too little: %q", out)
	}
	for _, l := range lines {
		f := strings.Fields(l)
		if f[0] == "os/exec" {
			t.Errorf("the library depends on os/exec")
		}
		for _, imp := range f[1:] {
			if imp == "golang.zx2c4.com/wireguard/ipc" && f[0] != "golang.zx2c4.com/wireguard/device" {
				t.Errorf("%s imports wireguard/ipc", f[0])
			}
		}
	}
}
