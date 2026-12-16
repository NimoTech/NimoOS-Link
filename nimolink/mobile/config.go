package nimolink

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

// options are the configuration's "options" (design §3.3).
type options struct {
	LogLevel engine.Level
	PathMode string // the engine's Mode: "" (auto), "direct" or "relay"
	PairHost string // the address pairing was done with; "" when not given
}

// configJSON is the configuration (design §3.3). Unknown fields are ignored.
type configJSON struct {
	Pairing    *engine.Config `json:"pairing"`
	PrivateKey string         `json:"private_key"`
	PairHost   string         `json:"pair_host"`
	Options    struct {
		LogLevel string `json:"log_level"`
		PathMode string `json:"path_mode"`
	} `json:"options"`
}

func badConfig(format string, a ...interface{}) error {
	return fmt.Errorf(ErrorBadConfig+": "+format, a...)
}

// parseConfig reads and checks a configuration: the pairing as
// PROTOCOL.md §2 step 4 says, the private key, the options.
func parseConfig(s string) (engine.Config, options, error) {
	var cj configJSON
	if err := json.Unmarshal([]byte(s), &cj); err != nil {
		return engine.Config{}, options{}, badConfig("not a configuration: %v", err)
	}
	if cj.Pairing == nil {
		return engine.Config{}, options{}, badConfig("no pairing")
	}
	c := *cj.Pairing
	if err := engine.ValidatePairing(c); err != nil {
		return engine.Config{}, options{}, badConfig("%v", err)
	}
	if _, err := engine.HexKey(cj.PrivateKey); err != nil {
		return engine.Config{}, options{}, badConfig("private_key is not a WireGuard key (32 bytes, base64)")
	}
	c.PrivateKey = engine.NewSecret(cj.PrivateKey)
	var o options
	switch cj.Options.LogLevel {
	case "", "info":
		o.LogLevel = engine.LevelInfo
	case "debug":
		o.LogLevel = engine.LevelDebug
	case "warn":
		o.LogLevel = engine.LevelWarn
	default:
		return engine.Config{}, options{}, badConfig("log_level %q: debug, info or warn", cj.Options.LogLevel)
	}
	switch cj.Options.PathMode {
	case "", PathModeAuto:
	case PathModeDirect, PathModeRelay:
		o.PathMode = cj.Options.PathMode
	default:
		return engine.Config{}, options{}, badConfig("path_mode %q: auto, direct or relay", cj.Options.PathMode)
	}
	// pair_host is only the host; the engine takes the address pairing
	// was done with as a URL (ChooseEndpoint, MaybeHome).
	if h := strings.Trim(strings.TrimSpace(cj.PairHost), "[]"); h != "" {
		if strings.ContainsAny(h, "/?#@ ") || (strings.Contains(h, ":") && !isIP(h)) {
			return engine.Config{}, options{}, badConfig("pair_host %q is not a host", cj.PairHost)
		}
		o.PairHost = h
		c.NAS = (&url.URL{Scheme: "http", Host: hostForURL(h)}).String()
	} else {
		c.NAS = ""
	}
	return c, o, nil
}

func isIP(h string) bool {
	_, err := netip.ParseAddr(h)
	return err == nil
}

func hostForURL(h string) string {
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		return "[" + h + "]"
	}
	return h
}

// settingsFor is what the tunnel device needs (design §3.2 Settings).
func settingsFor(c engine.Config) *Settings {
	_, ipnet, _ := net.ParseCIDR(c.Subnet) // checked by ValidatePairing
	ones, _ := ipnet.Mask.Size()
	mtu := c.MTU
	if mtu == 0 {
		mtu = 1280
	}
	return &Settings{
		Address:      c.ClientAddress,
		PrefixLength: ones,
		SubnetMask:   net.IP(ipnet.Mask).String(),
		Route:        ipnet.IP.String(),
		MTU:          mtu,
		NASAddress:   c.NASAddress,
	}
}

// tunnelPrefix is the tunnel's own network, whose addresses are never
// candidates.
func tunnelPrefix(c engine.Config) netip.Prefix {
	p, _ := netip.ParsePrefix(c.Subnet)
	return p.Masked()
}
