//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

const pidFile = "/run/nimolink.pid"

// pathFile says how the running tunnel reaches the NAS ("<type> <endpoint>").
// A variable for tests.
var pathFile = "/run/nimolink.path"

func ipCmd(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

// runUp brings the tunnel up and stays in the foreground until a signal.
// mode is -path: "" (automatic), "relay" or "direct".
func runUp(c Config, endpoint string, forced bool, mode string, extraAllowed []string, trace io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("`nimolink up` creates a network interface: run it as root")
	}
	conf, err := engine.UAPIConfig(c.engine(), endpoint, extraAllowed)
	if err != nil {
		return err
	}
	mtu := c.MTU
	if mtu <= 0 {
		mtu = 1280
	}
	tdev, err := tun.CreateTUN(ifName, mtu)
	if err != nil {
		return fmt.Errorf("cannot create %s: %v", ifName, err)
	}
	level := device.LogLevelError
	if trace != nil {
		level = device.LogLevelVerbose
	}
	// One UDP port for WireGuard and STUN: the NAT maps both alike.
	bind := direct.NewBind(conn.NewDefaultBind())
	agent := direct.NewAgent(bind)
	dev := device.NewDevice(tdev, bind, device.NewLogger(level, "wireguard: "))
	defer dev.Close()
	if err := dev.IpcSet(conf); err != nil {
		return fmt.Errorf("cannot configure the tunnel: %v", err)
	}
	if err := dev.Up(); err != nil {
		return err
	}
	_, subnet, _ := net.ParseCIDR(c.Subnet)
	ones, _ := subnet.Mask.Size()
	if err := ipCmd("address", "replace", c.ClientAddress+"/"+strconv.Itoa(ones), "dev", ifName); err != nil {
		return err
	}
	if err := ipCmd("link", "set", "dev", ifName, "up"); err != nil {
		return err
	}
	for _, extra := range extraAllowed {
		if err := ipCmd("route", "replace", extra, "dev", ifName); err != nil {
			return err
		}
	}

	// `status` and `down` find the running tunnel through these.
	uapiFile, err := ipc.UAPIOpen(ifName)
	if err != nil {
		return err
	}
	listener, err := ipc.UAPIListen(ifName, uapiFile)
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() {
		for {
			cn, err := listener.Accept()
			if err != nil {
				return
			}
			go dev.IpcHandle(cn)
		}
	}()
	// Without its pid file `down` cannot find this process: refuse to run
	// (the deferred closes above take the interface and device down again).
	if err := writePidFile(pidFile, os.Getpid()); err != nil {
		return fmt.Errorf("cannot write %s: %v", pidFile, err)
	}
	defer os.Remove(pidFile)
	clearPath() // one left by a killed `up` is not ours
	defer os.Remove(pathFile)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	via := endpoint
	var start engine.Path
	if endpoint != "" {
		start = engine.Path{Type: "endpoint", Endpoint: endpoint}
		setPath(start)
	} else {
		via = "a path still to be found"
	}
	if !forced && c.RemoteURL != "" {
		eng, err := engine.New(c.engine(), dev, bind, agent, engine.Options{Mode: mode, Endpoint: endpoint, Trace: trace}, cliHooks(os.Stdout, start))
		if err != nil {
			return err
		}
		go func() {
			if eng.Run(ctx) != nil {
				dev.Close() // `up` ends: the device was removed, there is nothing to retry
			}
		}()
	}

	fmt.Printf("tunnel up: this device is %s, the NAS is %s (via %s)\n", c.ClientAddress, c.NASAddress, via)
	wait := 10 * time.Second
	if endpoint == "" || (!forced && c.RemoteURL != "") {
		wait = 25 * time.Second // connect, or the relay, may have to find the way first
	}
	go reportHandshake(os.Stdout, c.NASAddress, wait, 500*time.Millisecond, func() engine.TunnelStatus {
		get, _ := dev.IpcGet()
		return engine.ParseStatus(get)
	}, dev.Wait())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	select {
	case <-sig:
	case <-dev.Wait():
	}
	fmt.Println("tunnel down")
	return nil
}

func runStatus() error {
	cn, err := net.DialTimeout("unix", "/var/run/wireguard/"+ifName+".sock", 2*time.Second)
	if err != nil {
		return classifyControlErr(err)
	}
	defer cn.Close()
	_ = cn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(cn, "get=1\n\n"); err != nil {
		return err
	}
	var b strings.Builder
	r := bufio.NewReader(cn)
	for {
		line, err := r.ReadString('\n')
		b.WriteString(line)
		if err != nil || line == "\n" {
			break
		}
	}
	fmt.Println(statusLine(engine.ParseStatus(b.String()), time.Now()))
	if p, err := os.ReadFile(pathFile); err == nil && len(strings.TrimSpace(string(p))) > 0 {
		fmt.Printf("path: %s\n", strings.TrimSpace(string(p)))
	}
	return nil
}

// inspectPid reads the pid file and decides what it points at.
func inspectPid() (string, int, downOutcome, error) {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return "", 0, downStale, err
	}
	own, err := os.Executable()
	if err != nil {
		return "", 0, downStale, err
	}
	if r, err := filepath.EvalSymlinks(own); err == nil {
		own = r
	}
	// Only signal a process that is this program: the pid file can be stale.
	exe, exeErr := "", error(nil)
	if pid, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && pid > 1 {
		if link, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe"); err != nil {
			exeErr = err
		} else if strings.HasSuffix(link, " (deleted)") {
			exe = link
		} else if r, err := filepath.EvalSymlinks(link); err != nil {
			exe = link
		} else {
			exe = r
		}
	}
	if errors.Is(exeErr, os.ErrPermission) {
		return "", 0, downStale, errNeedRoot
	}
	pid, outcome := decideDown(string(b), exe, exeErr, own)
	return string(b), pid, outcome, nil
}

func init() {
	// The tunnel is up when the pid file names a live nimolink process. When
	// that cannot be told (no permission), pairing is not blocked.
	tunnelRunning = func() bool {
		_, _, outcome, err := inspectPid()
		return err == nil && outcome == downSignal
	}
}

func runDown() error {
	_, pid, outcome, err := inspectPid()
	if err != nil {
		return classifyControlErr(err)
	}
	switch outcome {
	case downStale:
		_ = os.Remove(pidFile)
		return errTunnelDown
	case downForeign:
		return fmt.Errorf("process %d holds %s but was started from a different or replaced binary: stop it with `kill %d` if it is the tunnel", pid, pidFile, pid)
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			_ = os.Remove(pidFile)
		}
		return classifyControlErr(err)
	}
	return nil
}

// clearPath forgets any path on disk.
func clearPath() { _ = os.Remove(pathFile) }

// setPath records the path for `status`.
func setPath(p engine.Path) {
	_ = os.WriteFile(pathFile, []byte(p.Type+" "+p.Endpoint+"\n"), 0o644)
}

// cliHooks print what the engine reports, as `up` always has: each path it
// moves the tunnel onto ("path: …", also written for `status`), the events
// that need the user's attention, and the lines meant for people. start is
// the path `up` set before the engine ran.
func cliHooks(out io.Writer, start engine.Path) engine.Hooks {
	shown := engine.State{Path: start}
	return engine.Hooks{
		OnState: func(s engine.State) {
			if s.Path == shown.Path && s.Since.Equal(shown.Since) {
				return // only readiness or the relay connection changed
			}
			shown = s
			setPath(s.Path)
			fmt.Fprintf(out, "path: %s %s\n", s.Path.Type, s.Path.Endpoint)
		},
		OnEvent: func(ev engine.Event) {
			switch ev.Kind {
			case engine.KindRepairRequired, engine.KindRelayUnsupported, engine.KindConnectUnsupported, engine.KindNASKeyChanged:
				fmt.Fprintln(out, ev.Message)
			}
		},
		Log: func(l engine.Level, line string) {
			if l >= engine.LevelInfo {
				fmt.Fprintln(out, line)
			}
		},
	}
}
