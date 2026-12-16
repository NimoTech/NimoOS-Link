package nimolink

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// network is what the app said about the current default network (design
// §3.4): its kind and its usable addresses.
type network struct {
	Kind     string
	Prefixes []netip.Prefix // filtered, IPv4 first, at most maxLocal
	Warnings []string       // entries skipped
}

// rawAddr is one address as the app or the interfaces give it.
type rawAddr struct {
	Addr  string `json:"addr"`
	Iface string `json:"iface"`
}

// maxLocal: at most this many own addresses become candidates (as
// direct.LocalCandidates).
const maxLocal = 6

// parseNetwork reads the network JSON. Only JSON that cannot be read is an
// error (BAD_NETWORK); entries that are no address are skipped with a
// warning. "" says nothing: no kind, no addresses. The kind is kept as the
// app gave it (Status.Network); only "none" changes what the library does.
func parseNetwork(s string, tunnel netip.Prefix) (network, error) {
	if strings.TrimSpace(s) == "" {
		return network{}, nil
	}
	var nj struct {
		Kind      string    `json:"kind"`
		Addresses []rawAddr `json:"addresses"`
	}
	if err := json.Unmarshal([]byte(s), &nj); err != nil {
		return network{}, fmt.Errorf(ErrorBadNetwork+": not a network: %v", err)
	}
	nw := network{Kind: nj.Kind}
	nw.Prefixes, nw.Warnings = filterAddrs(nj.Addresses, tunnel)
	return nw, nil
}

// filterAddrs keeps the addresses that can be candidates (design §3.4):
// not loopback, link-local, multicast, unspecified or inside the tunnel's
// network, nor on a VPN's interface (utun, ipsec, tun, ppp). An address
// without a prefix length is kept as /32 or /128: a candidate, but no
// network for MaybeHome. IPv4 first, at most maxLocal.
func filterAddrs(in []rawAddr, tunnel netip.Prefix) (kept []netip.Prefix, warnings []string) {
	seen := map[netip.Addr]bool{}
	for _, r := range in {
		if vpnInterface(r.Iface) {
			continue
		}
		p, err := parseAddr(r.Addr)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped address %q (%s): %v", r.Addr, r.Iface, err))
			continue
		}
		a := p.Addr()
		if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() ||
			(tunnel.IsValid() && tunnel.Contains(a)) || seen[a] {
			continue
		}
		seen[a] = true
		kept = append(kept, p)
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].Addr().Is4() && !kept[j].Addr().Is4() })
	if len(kept) > maxLocal {
		kept = kept[:maxLocal]
	}
	return kept, warnings
}

func vpnInterface(name string) bool {
	for _, p := range []string{"utun", "ipsec", "tun", "ppp"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// parseAddr reads "addr[%zone][/bits]".
func parseAddr(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	addr, bits, hasBits := strings.Cut(s, "/")
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an IP address")
	}
	a = a.Unmap()
	if !hasBits {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(a.String() + "/" + bits)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("bad prefix length")
	}
	return p, nil
}

// localAddrs is the engine's LocalAddrs: the app's addresses; without any,
// on iOS the interfaces' (read with readIfaces, filtered alike), elsewhere
// none (design §3.4: Android cannot read them).
func localAddrs(nw network, goos string, readIfaces func() ([]rawAddr, error), tunnel netip.Prefix) []netip.Prefix {
	if len(nw.Prefixes) > 0 {
		return nw.Prefixes
	}
	if goos != "ios" || readIfaces == nil {
		return nil
	}
	raw, err := readIfaces()
	if err != nil {
		return nil
	}
	kept, _ := filterAddrs(raw, tunnel)
	return kept
}

// systemInterfaces reads this machine's interfaces that are up.
func systemInterfaces() ([]rawAddr, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []rawAddr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				out = append(out, rawAddr{Addr: ipn.String(), Iface: ifc.Name})
			}
		}
	}
	return out, nil
}
