// Package nimolink is the NimoLink client for the iOS and Android apps,
// built with gomobile (design 2026-12-14-nimolink-mobile-library §3). It
// runs WireGuard over the tunnel device the system gives it and finds the
// best path to the NAS as the command line does (nimolink/engine).
//
// gomobile exports only signed integers, float64, bool, string, []byte,
// pointers to exported structs, interfaces and functions with at most
// (T, error): lists are JSON strings, enumerations string constants, times
// int64 milliseconds (Unix time).
//
// Names only grow (design §3.9): once a build has gone out, exported names
// and the values of states, paths, kinds, codes and problems are never
// changed or removed (mobile/testdata/names.txt). Apps ignore values they
// do not know.
package nimolink

import (
	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

// States (Status.State, design §4.3).
const (
	StateEstablishing = "establishing"
	StateReady        = "ready"
	StateStopped      = "stopped"
)

// Paths (Status.Path; "" while there is none).
const (
	PathEndpoint = "endpoint" // pairing's endpoint
	PathLAN      = "lan"
	PathIPv6     = "ipv6"
	PathSTUN     = "stun"
	PathRelay    = "relay"
)

// The relay fallback (Status.Relay; "" while unused).
const (
	RelayConnecting  = "connecting"
	RelayOpen        = "open"
	RelayUnavailable = "unavailable" // status 2: retrying
	RelayUnsupported = "unsupported" // the NAS is too old
	RelayFailed      = "failed"      // dial or TLS failed: retrying
)

// Event kinds (design §3.6).
const (
	KindFirstHandshake     = "first_handshake"
	KindRepairRequired     = "repair_required"
	KindRelayUnavailable   = "relay_unavailable"
	KindRelayUnsupported   = "relay_unsupported"
	KindConnectUnsupported = "connect_unsupported"
	KindNASKeyChanged      = "nas_key_changed"
	KindProtectFailed      = "protect_failed"
	KindWarning            = "warning"
	KindStopped            = "stopped" // always the last event
)

// Event codes (design §3.6).
const (
	// repair_required
	CodeClientInvalid = "CLIENT_INVALID"
	CodeTokenInvalid  = "TOKEN_INVALID"
	CodeTokenRequired = "TOKEN_REQUIRED"
	CodeRelayStatus1  = "RELAY_STATUS_1"
	// relay_unavailable
	CodeRelayStatus2 = "RELAY_STATUS_2"
	// relay_unsupported, connect_unsupported, nas_key_changed, protect_failed
	CodeRelayUnsupported   = "RELAY_UNSUPPORTED"
	CodeConnectUnsupported = "CONNECT_UNSUPPORTED"
	CodeNASKeyChanged      = "NAS_KEY_CHANGED"
	CodeProtectFailed      = "PROTECT_FAILED"
	// warning: STUN did not answer; an entry of the network JSON was skipped
	CodeSTUNFailed = "STUN_FAILED"
	CodeBadAddress = "BAD_ADDRESS"
	// stopped (also PROTECT_FAILED)
	CodeHostStop       = "HOST_STOP"
	CodeRepairRequired = "REPAIR_REQUIRED"
	CodeTUNFailed      = "TUN_FAILED"
	CodeInternal       = "INTERNAL"
)

// Problems (Status.Problem: why the tunnel is not ready; design §3.5).
const (
	ProblemStarting         = "STARTING"
	ProblemNoNetwork        = "NO_NETWORK"
	ProblemNoRemote         = "NO_REMOTE"
	ProblemNASUnreachable   = "NAS_UNREACHABLE"
	ProblemDirectOff        = "DIRECT_OFF"
	ProblemNASBusy          = "NAS_BUSY"
	ProblemRateLimited      = "RATE_LIMITED"
	ProblemRelayUnavailable = "RELAY_UNAVAILABLE"
	ProblemRelayFailed      = "RELAY_FAILED"
	ProblemNoDirectPath     = "NO_DIRECT_PATH"
	ProblemNASTooOld        = "NAS_TOO_OLD"
	ProblemNASKeyChanged    = "NAS_KEY_CHANGED"
	ProblemPathLost         = "PATH_LOST"
)

// What Start's errors begin with ("BAD_CONFIG: …"; design §3.2).
const (
	ErrorBadConfig      = "BAD_CONFIG"
	ErrorBadNetwork     = "BAD_NETWORK"
	ErrorBadTUN         = "BAD_TUN"
	ErrorAlreadyStarted = "ALREADY_STARTED"
	ErrorProtectFailed  = "PROTECT_FAILED"
)

// Host.Log levels.
const (
	LogDebug = 0
	LogInfo  = 1
	LogWarn  = 2
	LogError = 3
)

// The network JSON's kind (design §3.4).
const (
	NetworkWifi     = "wifi"
	NetworkCellular = "cellular"
	NetworkEthernet = "ethernet"
	NetworkOther    = "other"
	NetworkNone     = "none"
)

// options.path_mode in the configuration (design §3.3).
const (
	PathModeAuto   = "auto"
	PathModeDirect = "direct" // never the relay; for testing
	PathModeRelay  = "relay"  // only the relay; for testing
)

// KeyPair is a WireGuard key pair, both base64 (32 bytes).
type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// GenerateKeyPair makes a new WireGuard key pair, for pairing.
func GenerateKeyPair() (*KeyPair, error) {
	priv, pub, err := engine.NewKeyPair()
	if err != nil {
		return nil, err
	}
	return &KeyPair{PrivateKey: priv, PublicKey: pub}, nil
}

// CheckConfig checks a configuration (design §3.3) as Start does. Its
// error begins with BAD_CONFIG and says what is wrong.
func CheckConfig(config string) error {
	_, _, err := parseConfig(config)
	return err
}

// Settings is what the system's VPN needs to set up the tunnel device.
type Settings struct {
	Address      string `json:"address"`       // this device in the tunnel, e.g. "100.91.200.2"
	PrefixLength int    `json:"prefix_length"` // 24
	SubnetMask   string `json:"subnet_mask"`   // "255.255.255.0" (iOS)
	Route        string `json:"route"`         // "100.91.200.0": route only this /24
	MTU          int    `json:"mtu"`           // 1280
	NASAddress   string `json:"nas_address"`   // "100.91.200.1"
}

// TunnelSettings gives the tunnel device's settings for a configuration.
func TunnelSettings(config string) (*Settings, error) {
	c, _, err := parseConfig(config)
	if err != nil {
		return nil, err
	}
	return settingsFor(c), nil
}

// Host is what the app gives the library (design §3.2, §3.8). OnStatus,
// OnEvent and Log come one at a time, in order, from the library's own
// thread; they should return quickly. Protect and Resolve are called on the
// thread about to use the socket or name.
type Host interface {
	// Protect keeps a socket out of the VPN. Android: return
	// VpnService.protect(fd). iOS: return true.
	Protect(fd int) bool
	// Resolve returns host's addresses, comma-separated; "" lets the
	// library use the system's resolver.
	Resolve(host string) string
	OnStatus(s *Status)
	OnEvent(e *Event)
	// Log gets a line without credentials; level is LogDebug…LogError.
	Log(level int, line string)
}

// Status is where the tunnel stands (design §3.5). Times are Unix
// milliseconds, 0 for never.
type Status struct {
	State                 string `json:"state"` // StateEstablishing, StateReady or StateStopped
	StateSinceMs          int64  `json:"state_since_ms"`
	Path                  string `json:"path"`     // "" or a Path… constant
	Endpoint              string `json:"endpoint"` // the NAS's host:port; for the relay, the remote address's host
	LastHandshakeMs       int64  `json:"last_handshake_ms"`
	FirstHandshakeAfterMs int64  `json:"first_handshake_after_ms"` // from Start to the first handshake
	RxBytes               int64  `json:"rx_bytes"`                 // WireGuard's, handshakes and keepalives included
	TxBytes               int64  `json:"tx_bytes"`
	AppRxBytes            int64  `json:"app_rx_bytes"` // through the tunnel device only: use these to tell idleness
	AppTxBytes            int64  `json:"app_tx_bytes"`
	Relay                 string `json:"relay"`   // "" or a Relay… constant
	Problem               string `json:"problem"` // why not ready: a Problem… constant; "" when ready
	Network               string `json:"network"` // the kind the app last gave
}

// Event is something that happened (design §3.6). Kinds and codes are the
// Kind… and Code… constants; ignore ones you do not know.
type Event struct {
	Kind      string `json:"kind"`
	Code      string `json:"code"`
	Message   string `json:"message"` // a short English sentence, for logs
	Fatal     bool   `json:"fatal"`   // the library stops: a stopped event follows
	AtMs      int64  `json:"at_ms"`
	Path      string `json:"path"`
	Endpoint  string `json:"endpoint"`
	ElapsedMs int64  `json:"elapsed_ms"` // first_handshake: from Start
}
