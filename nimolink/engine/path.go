package engine

import (
	"net/netip"
	"strings"
	"time"
)

// Path is where WireGuard packets go and how that was found.
type Path struct {
	Type     string // lan, ipv6, stun, endpoint (pairing's, or -endpoint), or relay
	Endpoint string // for relay, the remote address's host
}

// The relay is the last resort: any direct path that answers beats it.
var rank = map[string]int{"lan": 0, "endpoint": 0, "ipv6": 1, "stun": 2, "relay": 3}

// ShouldSwitch: take found when there is no path yet, when the current one
// stopped answering, or when found is better (home beats the internet).
// The same address under another name is no change.
func ShouldSwitch(cur Path, curAlive bool, found Path) bool {
	if found.Endpoint == "" || found.Endpoint == cur.Endpoint {
		return false
	}
	if cur.Endpoint == "" || !curAlive {
		return true
	}
	return rank[found.Type] < rank[cur.Type]
}

// AttemptDue: look for a path when the address set changed, once when the
// current path just died, and otherwise only when the backoff allows.
func AttemptDue(now, next time.Time, died, addrsChanged bool) bool {
	return addrsChanged || died || !now.Before(next)
}

// AliveForSwitch: is the current path still good, for ShouldSwitch? Right
// after a network change only an answer in this round counts — a handshake
// from before the move says nothing.
func AliveForSwitch(fresh, addrsChanged, answered bool) bool {
	if addrsChanged {
		return answered
	}
	return fresh
}

// PathStaleAfter: how long without a handshake before the current path counts
// as dead. WireGuard shakes hands again 120 s after the last handshake once a
// packet is sent; keepalive sends one every keepalive seconds (25 by default);
// 15 s of slack.
func PathStaleAfter(keepalive int) time.Duration {
	if keepalive <= 0 {
		keepalive = 25
	}
	return time.Duration(120+keepalive+15) * time.Second
}

// rxSilence: a path over the internet that received nothing for this long
// is dead. The NAS sends a keepalive every 10 s over one (PROTOCOL.md §7).
const rxSilence = 25 * time.Second

// PathDead: has p stopped carrying the tunnel? A path over the internet
// (ipv6, stun) after rxSilence without a packet in, any direct path after
// PathStaleAfter without a handshake (lan and endpoint: the NAS sends them
// no keepalive). The relay ends with its connection, not here.
func PathDead(p Path, now, lastHandshake, lastRx time.Time, keepalive int) bool {
	switch p.Type {
	case "relay":
		return false
	case "ipv6", "stun":
		if now.Sub(lastRx) >= rxSilence {
			return true
		}
	}
	return lastHandshake.IsZero() || now.Sub(lastHandshake) >= PathStaleAfter(keepalive)
}

// InitialEndpoint picks where WireGuard starts sending. One the user gave is
// used as it is (forced: no connect). Otherwise pairing's endpoint — unless
// the NAS has a remote address and that endpoint does not resolve here (a
// home-only name away from home): then none, and connect finds the way.
func InitialEndpoint(c Config, override string, resolves func(string) bool) (ep string, forced bool, err error) {
	if override != "" {
		return override, true, nil
	}
	ep, err = ChooseEndpoint(c, "")
	if c.RemoteURL == "" {
		return ep, false, err
	}
	if err != nil || !resolves(ep) {
		return "", false, nil
	}
	return ep, false, nil
}

// MaybeHome: may this machine be at home? One of its networks (local, whose
// prefix is known: not /32 or /128) holds one of pairing's endpoints or the
// address pairing was done with (pairHost). Names are not looked up.
func MaybeHome(local []netip.Prefix, endpoints []string, pairHost string) bool {
	var addrs []netip.Addr
	for _, ep := range endpoints {
		if ap, err := netip.ParseAddrPort(ep); err == nil {
			addrs = append(addrs, ap.Addr().Unmap())
		}
	}
	if a, err := netip.ParseAddr(strings.Trim(pairHost, "[]")); err == nil {
		addrs = append(addrs, a.Unmap())
	}
	for _, p := range local {
		if !p.IsValid() || p.Bits() == p.Addr().BitLen() {
			continue // only an address, no network
		}
		for _, a := range addrs {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}
