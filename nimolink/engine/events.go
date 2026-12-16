package engine

import "time"

// Level is a log line's level.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo        // what the command line prints
	LevelWarn
	LevelError
)

// Event is something the host may have to act on (design §3.6).
type Event struct {
	Kind    string // Kind* below
	Code    string // the reason, for repair_required and the like
	Message string // an English sentence for logs; the command line prints it
	Fatal   bool   // Run ends after it
	At      time.Time
	Path    Path          // the path at the time
	Elapsed time.Duration // first_handshake: since Run started
}

// Event kinds. Names are only ever added (design §3.9). The host reports
// "stopped" itself, once Run has returned.
const (
	KindFirstHandshake     = "first_handshake"
	KindRepairRequired     = "repair_required"
	KindRelayUnavailable   = "relay_unavailable"
	KindRelayUnsupported   = "relay_unsupported"
	KindConnectUnsupported = "connect_unsupported"
	KindNASKeyChanged      = "nas_key_changed"
	KindProtectFailed      = "protect_failed"
	KindWarning            = "warning"
)

// State is where the tunnel stands.
type State struct {
	// Ready: the current path has had a WireGuard handshake since it was
	// chosen (since the last network change, if later) — or, after a
	// network change, answered that round's checks and stayed — and is not
	// dead (PathDead; on the relay: its fallback connection is open).
	Ready bool
	// Since: when the engine put the tunnel on Path (taken just before
	// WireGuard was told). Zero for the path it was started on
	// (Options.Endpoint); a new value, even for the same path, means the
	// tunnel was moved onto it again.
	Since time.Time
	Path  Path
	Relay string // the fallback connection: Relay* below
	// Problem: why it is not Ready (Problem*, problem.go); "" when Ready.
	Problem string
}

// The fallback connection's states (State.Relay).
const (
	RelayNone        = ""            // none open, none being dialed
	RelayConnecting  = "connecting"  // being dialed
	RelayOpen        = "open"        // open: carrying the tunnel, or kept for a while after it moved to a direct path
	RelayUnavailable = "unavailable" // the NAS answered status 2; dialed again after a backoff
	RelayUnsupported = "unsupported" // the NAS does not offer it; not asked again for an hour
	RelayFailed      = "failed"      // the dial failed, or the connection under the tunnel was lost; dialed again after a backoff
)
