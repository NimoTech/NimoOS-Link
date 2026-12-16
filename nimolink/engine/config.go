// Package engine finds and keeps the way to the NAS for a NimoLink client:
// pairing's endpoint, connect with STUN and signed checks, the relay
// fallback, and the rules for moving between them (PROTOCOL.md §7, §8). It
// drives a wireguard-go device it is handed and does nothing platform
// specific itself: no files, no external commands, no TUN. The command line
// and the phone library share it.
package engine

import (
	"net"
	"net/url"
)

// Config is what pairing produced. The two credentials are Secrets: they do
// not show when the Config is printed or marshalled.
type Config struct {
	NAS           string   `json:"nas"` // the address pairing was done with
	Username      string   `json:"username"`
	DeviceID      int      `json:"device_id"`
	DeviceToken   Secret   `json:"device_token"`
	PrivateKey    Secret   `json:"private_key"`
	NASPublicKey  string   `json:"nas_public_key"`
	NASAddress    string   `json:"nas_address"`
	ClientAddress string   `json:"client_address"`
	Subnet        string   `json:"subnet"`
	Port          int      `json:"port"`
	Endpoints     []string `json:"endpoints"`
	RemoteURL     string   `json:"remote_url"`
	Keepalive     int      `json:"keepalive"`
	MTU           int      `json:"mtu"`
	STUNServer    string   `json:"stun_server,omitempty"`
}

// STUNServerFor: what pairing said, else the remote address's host on 3478
// (the relay's wildcard name points at the relay host). Pairings from step 1
// have no stun_server and need no new pairing.
func STUNServerFor(c Config) string {
	if c.STUNServer != "" {
		return c.STUNServer
	}
	u, err := url.Parse(c.RemoteURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return net.JoinHostPort(u.Hostname(), "3478")
}
