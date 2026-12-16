package engine

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"
)

func TestDirectWhy(t *testing.T) {
	dial := &url.Error{Op: "Post", URL: "https://x", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}}
	cert := &url.Error{Op: "Post", URL: "https://x", Err: x509.UnknownAuthorityError{}}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{fmt.Errorf("cannot reach the NAS at %s: %w", "https://x", dial), ProblemNASUnreachable},
		{fmt.Errorf("cannot reach the NAS at %s: %w", "https://x", &net.DNSError{Err: "no such host", Name: "x"}), ProblemNASUnreachable},
		{fmt.Errorf("cannot reach the NAS at %s: %w", "https://x", context.DeadlineExceeded), ProblemNASUnreachable},
		{fmt.Errorf("cannot reach the NAS at %s: %w", "https://x", cert), dirOther},
		{&StatusError{Status: 429, Message: "RATE_LIMITED"}, ProblemRateLimited},
		{&StatusError{Status: 503, Message: "BUSY"}, ProblemNASBusy},
		{&StatusError{Status: 503, Message: "AUTH_UNAVAILABLE"}, ProblemNASBusy},
		{&StatusError{Status: 400, Message: "BAD_REQUEST"}, dirOther},
		{ErrDirectOff, ProblemDirectOff},
		{ErrNoConnect, dirUnsupported},
		{ErrNASKeyChanged, ProblemNASKeyChanged},
		{fmt.Errorf("%w: %v", errNoAnswer, "timeout"), dirNoAnswer},
	} {
		if got := directWhy(tc.err); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.err, got, tc.want)
		}
	}
	// Its text is what the command line printed before.
	if s := (&StatusError{Status: 503, Message: "BUSY"}).Error(); s != "connect: the NAS answered HTTP 503 BUSY" {
		t.Fatalf("%q", s)
	}
}

func TestRelayWhy(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{errFallbackUnavailable, ProblemRelayUnavailable},
		{errFallbackUnsupported, relUnsupported},
		{fmt.Errorf("fallback: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}), relUnreachable},
		{fmt.Errorf("fallback: %w", x509.UnknownAuthorityError{}), ProblemRelayFailed},
		{fmt.Errorf("fallback: no status from the NAS: %v", "EOF"), ProblemRelayFailed},
	} {
		if got := relayWhy(tc.err); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestProblemFor(t *testing.T) {
	for _, tc := range []struct {
		dir, rel string
		noRemote bool
		want     string
	}{
		{"", "", false, ""},
		{"", "", true, ""},
		{ProblemNASUnreachable, relUnreachable, true, ProblemNoRemote},
		{ProblemNASKeyChanged, ProblemRelayUnavailable, false, ProblemNASKeyChanged},
		{ProblemDirectOff, relUnreachable, false, ProblemDirectOff},
		{dirUnsupported, relUnsupported, false, ProblemNASTooOld},
		{ProblemNASUnreachable, relUnreachable, false, ProblemNASUnreachable},
		{ProblemNASUnreachable, "", false, ProblemNASUnreachable},
		{ProblemNASUnreachable, ProblemRelayFailed, false, ProblemNASUnreachable},
		{ProblemRateLimited, ProblemRelayUnavailable, false, ProblemRateLimited},
		{ProblemNASBusy, "", false, ProblemNASBusy},
		{dirNoAnswer, ProblemRelayUnavailable, false, ProblemRelayUnavailable},
		{dirNoAnswer, ProblemRelayFailed, false, ProblemRelayFailed},
		{"", relUnreachable, false, ProblemRelayFailed},
		{dirNoAnswer, "", false, ProblemNoDirectPath},
		{dirNoAnswer, relUnsupported, false, ProblemNoDirectPath},
		{dirUnsupported, "", false, ""},
		{dirOther, "", false, ""},
	} {
		if got := problemFor(tc.dir, tc.rel, tc.noRemote); got != tc.want {
			t.Errorf("%q + %q (no remote %v): %q, want %q", tc.dir, tc.rel, tc.noRemote, got, tc.want)
		}
	}
}
