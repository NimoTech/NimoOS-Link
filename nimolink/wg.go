package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

const ifName = "nimolink0"

// downOutcome is what `down` may do with the pid file.
type downOutcome int

const (
	downStale   downOutcome = iota // no such process / garbage: the file is stale
	downSignal                     // the process is this program: stop it
	downForeign                    // a live process, but not this program
)

// decideDown decides what `down` may do with the pid file. It signals only a
// process whose executable is this very program: the pid file goes stale when
// `up` is killed without cleaning up, and the number may belong to anything
// by now. exe is what /proc/<pid>/exe resolved to (symlinks evaluated), exeErr
// the failure to resolve it, own this program's path (also resolved). The pid
// is returned whenever a process holds the number.
func decideDown(pidText, exe string, exeErr error, own string) (int, downOutcome) {
	pid, err := strconv.Atoi(strings.TrimSpace(pidText))
	if err != nil || pid <= 1 {
		return 0, downStale
	}
	if errors.Is(exeErr, os.ErrNotExist) || errors.Is(exeErr, syscall.ESRCH) {
		return 0, downStale
	}
	if exeErr != nil || exe == "" || own == "" || strings.HasSuffix(exe, " (deleted)") || exe != own {
		return pid, downForeign
	}
	return pid, downSignal
}

// staleAfter: WireGuard shakes hands again at least every two minutes while
// traffic (or the keepalive) flows; three minutes without one is a dead tunnel.
const staleAfter = 3 * time.Minute

func statusLine(st engine.TunnelStatus, now time.Time) string {
	switch {
	case st.LastHandshake.IsZero():
		return fmt.Sprintf("no handshake yet with %s — the NAS did not answer (wrong address, port blocked, or this device was removed)", st.Endpoint)
	case now.Sub(st.LastHandshake) > staleAfter:
		return fmt.Sprintf("stale: last handshake %s ago with %s — the NAS stopped answering", now.Sub(st.LastHandshake).Round(time.Second), st.Endpoint)
	}
	how := "direct to " + st.Endpoint
	if st.Endpoint == direct.RelayEndpoint.String() {
		how = "over the relay"
	}
	return fmt.Sprintf("%s, handshake %s ago, received %d bytes, sent %d bytes",
		how, now.Sub(st.LastHandshake).Round(time.Second), st.Rx, st.Tx)
}

// reportHandshake says plainly whether the NAS answered, so the user is not
// left guessing: "connected" on the first handshake within wait, else the
// status line. A handshake that still comes later (over the relay, or on a
// later direct attempt) is reported too, with how long it took. It returns
// once it has said connected, or when done closes.
func reportHandshake(out io.Writer, nas string, wait, poll time.Duration, status func() engine.TunnelStatus, done <-chan struct{}) {
	start := time.Now()
	t := time.NewTicker(poll)
	defer t.Stop()
	late := false
	for {
		st := status()
		switch {
		case !st.LastHandshake.IsZero() && late:
			fmt.Fprintf(out, "connected after %s: open http://%s/\n", time.Since(start).Round(time.Second), nas)
			return
		case !st.LastHandshake.IsZero():
			fmt.Fprintf(out, "connected: open http://%s/\n", nas)
			return
		case !late && time.Since(start) >= wait:
			fmt.Fprintln(out, statusLine(st, time.Now()))
			late = true
		}
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}

var (
	errTunnelDown = errors.New("the tunnel is not up (start it with `nimolink up`)")
	errNeedRoot   = errors.New("permission denied: the tunnel belongs to root, run this command with sudo")
)

// classifyControlErr turns a failure to reach the running tunnel (dialling its
// control socket, or signalling its process) into a message: "not up" only
// when nothing is there, "run as root" on a permission error, and any other
// error as itself.
func classifyControlErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ESRCH):
		return errTunnelDown
	case errors.Is(err, os.ErrPermission), errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return errNeedRoot
	}
	return err
}

// writePidFile writes the pid through a fresh temporary file renamed over
// path, so a link planted at path is replaced, never followed.
func writePidFile(path string, pid int) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".nimolink-pid-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.WriteString(strconv.Itoa(pid)); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
