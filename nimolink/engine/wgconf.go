package engine

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ValidatePairing checks a pairing answer before anything is saved or
// installed: the network must be a /24 inside 100.64.0.0/10, the NAS its .1,
// this device a host 2-254 of it, and the numbers sane. A NAS (or something
// pretending to be one) must not be able to make the client route 0.0.0.0/0
// or a home network into the tunnel.
func ValidatePairing(c Config) error {
	bad := func(format string, a ...interface{}) error {
		return fmt.Errorf("the NAS sent an unusable network setting: "+format, a...)
	}
	ip, ipnet, err := net.ParseCIDR(c.Subnet)
	if err != nil || ip.To4() == nil {
		return bad("network %q is not an IPv4 network", c.Subnet)
	}
	if ones, bits := ipnet.Mask.Size(); ones != 24 || bits != 32 {
		return bad("network %s is not a /24", c.Subnet)
	}
	if !ip.Equal(ipnet.IP) {
		return bad("network %s has host bits set", c.Subnet)
	}
	if _, cgnat, _ := net.ParseCIDR("100.64.0.0/10"); !cgnat.Contains(ipnet.IP) {
		return bad("network %s is outside 100.64.0.0/10", c.Subnet)
	}
	base := ipnet.IP.To4()
	nas := net.ParseIP(c.NASAddress).To4()
	if nas == nil || !nas.Equal(net.IPv4(base[0], base[1], base[2], 1)) {
		return bad("the NAS address %q is not %d.%d.%d.1", c.NASAddress, base[0], base[1], base[2])
	}
	cl := net.ParseIP(c.ClientAddress).To4()
	if cl == nil || !ipnet.Contains(cl) || cl[3] < 2 || cl[3] > 254 {
		return bad("this device's address %q is not a host 2-254 of %s", c.ClientAddress, c.Subnet)
	}
	if c.Port < 1 || c.Port > 65535 {
		return bad("port %d", c.Port)
	}
	// 0 means "use the default" (1280 / 25).
	if c.MTU != 0 && (c.MTU < 576 || c.MTU > 1500) {
		return bad("MTU %d", c.MTU)
	}
	if c.Keepalive < 0 || c.Keepalive > 600 {
		return bad("keepalive %d", c.Keepalive)
	}
	if c.DeviceToken.IsZero() {
		return bad("no device token")
	}
	if _, err := HexKey(c.NASPublicKey); err != nil {
		return bad("the NAS's public key %q is not a WireGuard key", c.NASPublicKey)
	}
	return nil
}

// UAPIConfig is the wireguard-go configuration for the tunnel to the NAS.
// extraAllowed adds networks to route into the tunnel; only tests use it (to
// show that the NAS forwards nothing).
func UAPIConfig(c Config, endpoint string, extraAllowed []string) (string, error) {
	priv, err := HexKey(c.PrivateKey.Reveal())
	if err != nil {
		return "", errors.New("the stored private key is unusable: pair again")
	}
	pub, err := HexKey(c.NASPublicKey)
	if err != nil {
		return "", errors.New("the stored NAS key is unusable: pair again")
	}
	if _, _, err := net.ParseCIDR(c.Subnet); err != nil {
		return "", errors.New("the stored network is unusable: pair again")
	}
	// wireguard-go takes an address, not a name: resolve it here. No
	// endpoint yet is fine: connect finds one.
	if endpoint != "" {
		addr, err := net.ResolveUDPAddr("udp", endpoint)
		if err != nil {
			return "", fmt.Errorf("%q is not an endpoint (host:port)", endpoint)
		}
		endpoint = addr.String()
	}
	if err := ValidatePairing(c); err != nil {
		return "", err
	}
	keepalive := c.Keepalive
	if keepalive <= 0 {
		keepalive = 25
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\npublic_key=%s\n", priv, pub)
	if endpoint != "" {
		fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	}
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\nreplace_allowed_ips=true\nallowed_ip=%s\n", keepalive, c.Subnet)
	for _, extra := range extraAllowed {
		if _, _, err := net.ParseCIDR(extra); err != nil {
			return "", fmt.Errorf("%q is not a network", extra)
		}
		fmt.Fprintf(&b, "allowed_ip=%s\n", extra)
	}
	return b.String(), nil
}

// ChooseEndpoint picks where to send WireGuard packets: what the user said,
// else the address pairing was done with (it is reachable — pairing just
// used it), else the first address the NAS listed.
func ChooseEndpoint(c Config, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if u, err := url.Parse(c.NAS); err == nil && u.Hostname() != "" {
		return net.JoinHostPort(u.Hostname(), strconv.Itoa(c.Port)), nil
	}
	if len(c.Endpoints) > 0 {
		return c.Endpoints[0], nil
	}
	return "", errors.New("no address to connect to: give one with --endpoint host:port")
}

// TunnelStatus is what wireguard-go says about the NAS peer.
type TunnelStatus struct {
	Endpoint      string
	LastHandshake time.Time // zero: none yet
	Rx, Tx        int64
}

// ParseStatus reads wireguard-go's answer to "get=1".
func ParseStatus(get string) TunnelStatus {
	var st TunnelStatus
	var sec, nsec int64
	for _, line := range strings.Split(get, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "endpoint":
			st.Endpoint = v
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			st.Rx, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			st.Tx, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if sec > 0 {
		st.LastHandshake = time.Unix(sec, nsec)
	}
	return st
}

// FreshPeerConfig points the NAS peer at endpoint as a new peer: removed and
// added again with the same allowed IPs. WireGuard sends a handshake at most
// every 5 s per peer, so after a dead path one may have just gone out to
// nowhere; a new peer has no such history and, its keepalive switched on,
// shakes hands at once. Its session is lost, which costs nothing when the
// old path is dead.
func FreshPeerConfig(c Config, endpoint string, allowed []string) string {
	pub, _ := HexKey(c.NASPublicKey)
	keepalive := c.Keepalive
	if keepalive <= 0 {
		keepalive = 25
	}
	if len(allowed) == 0 {
		allowed = []string{c.Subnet}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\nremove=true\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=%d\n", pub, pub, endpoint, keepalive)
	for _, a := range allowed {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a)
	}
	return b.String()
}

// AllowedIPs reads the allowed IPs from wireguard-go's answer to "get=1".
func AllowedIPs(get string) []string {
	var out []string
	for _, line := range strings.Split(get, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "allowed_ip="); ok {
			out = append(out, v)
		}
	}
	return out
}

// EndpointConfig points the NAS peer at endpoint (a resolved host:port).
func EndpointConfig(c Config, endpoint string) string {
	pub, _ := HexKey(c.NASPublicKey)
	return fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", pub, endpoint)
}
