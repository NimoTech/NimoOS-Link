package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
)

// Why the tunnel is not ready (State.Problem; design §3.5). Names are only
// ever added (design §3.9).
const (
	ProblemStarting         = "STARTING"          // the start's (or a network change's) round is not over
	ProblemNoNetwork        = "NO_NETWORK"        // SetOffline(true)
	ProblemNoRemote         = "NO_REMOTE"         // pairing has no remote address: home only
	ProblemNASUnreachable   = "NAS_UNREACHABLE"   // the remote address does not answer (name, route, refused, timeout)
	ProblemDirectOff        = "DIRECT_OFF"        // connect: 404 DIRECT_OFF
	ProblemNASBusy          = "NAS_BUSY"          // connect: 503 (BUSY, AUTH_UNAVAILABLE) or another 5xx
	ProblemRateLimited      = "RATE_LIMITED"      // connect: 429
	ProblemRelayUnavailable = "RELAY_UNAVAILABLE" // the relay fallback answered status 2
	ProblemRelayFailed      = "RELAY_FAILED"      // the relay fallback's dial or TLS failed
	ProblemNoDirectPath     = "NO_DIRECT_PATH"    // no check answered, and no relay to use
	ProblemNASTooOld        = "NAS_TOO_OLD"       // neither connect nor the relay fallback is offered
	ProblemNASKeyChanged    = "NAS_KEY_CHANGED"   // connect answered with another NAS key
	ProblemPathLost         = "PATH_LOST"         // the path in use went dead: looking for another
)

// What a round or a fallback dial said, besides the Problem* values above.
const (
	dirNoAnswer    = "no_answer"   // connect answered, no check did
	dirUnsupported = "unsupported" // connect is not offered (ErrNoConnect)
	dirOther       = "other"
	relUnreachable = "unreachable" // the relay's address did not answer
	relUnsupported = "unsupported" // the NAS does not offer the relay
)

// StatusError: connect answered with an HTTP status it has no other error
// for.
type StatusError struct {
	Status  int
	Message string // the answer's message (its code)
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("connect: the NAS answered HTTP %d %s", e.Status, e.Message)
}

// directWhy: what a round's error says about the direct side.
func directWhy(err error) string {
	var se *StatusError
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNASKeyChanged):
		return ProblemNASKeyChanged
	case errors.Is(err, ErrDirectOff):
		return ProblemDirectOff
	case errors.Is(err, ErrNoConnect):
		return dirUnsupported
	case errors.Is(err, errNoAnswer):
		return dirNoAnswer
	case errors.As(err, &se) && se.Status == http.StatusTooManyRequests:
		return ProblemRateLimited
	case errors.As(err, &se) && se.Status >= 500:
		return ProblemNASBusy
	case unreachable(err):
		return ProblemNASUnreachable
	}
	return dirOther
}

// relayWhy: what a fallback dial's error says about the relay side.
func relayWhy(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errFallbackUnavailable):
		return ProblemRelayUnavailable
	case errors.Is(err, errFallbackUnsupported):
		return relUnsupported
	case unreachable(err):
		return relUnreachable
	}
	return ProblemRelayFailed
}

// unreachable: nothing answered at the address — no name, no route,
// refused, timed out — rather than something answering wrongly (a TLS
// certificate that is not the NAS's: often a Wi-Fi that wants a login).
func unreachable(err error) bool {
	var dns *net.DNSError
	var op *net.OpError
	var ne net.Error
	return errors.As(err, &dns) || (errors.As(err, &op) && op.Op == "dial") ||
		errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// problemFor: why the tunnel is not ready, from what the last round (dir)
// and the last fallback dial (rel) said since it stopped being ready; ""
// when they say nothing that names a reason. The first that applies:
// something only the NAS's owner or a new pairing can change, then nothing
// answering at all, then the NAS refusing for now, then the relay, then
// the checks.
func problemFor(dir, rel string, noRemote bool) string {
	switch {
	case dir == "" && rel == "":
		return ""
	case noRemote:
		return ProblemNoRemote
	case dir == ProblemNASKeyChanged, dir == ProblemDirectOff:
		return dir
	case dir == dirUnsupported && rel == relUnsupported:
		return ProblemNASTooOld
	case dir == ProblemNASUnreachable && (rel == "" || rel == relUnreachable || rel == ProblemRelayFailed):
		return ProblemNASUnreachable
	case dir == ProblemRateLimited, dir == ProblemNASBusy:
		return dir
	case rel == ProblemRelayUnavailable:
		return rel
	case rel == relUnreachable, rel == ProblemRelayFailed:
		return ProblemRelayFailed
	case dir == dirNoAnswer:
		return ProblemNoDirectPath
	case dir == ProblemNASUnreachable:
		return dir
	}
	return ""
}
