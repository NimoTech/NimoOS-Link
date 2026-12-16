package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/NimoTech/NimoOS-Link/nimolink/engine"
)

// API talks to the NAS's panel address: sign-in, pairing and removing a
// device. Requests go through engine.API, which hides credentials in a trace
// and refuses redirects.
type API struct{ engine.API }

func newAPI(base string, trace io.Writer) *API {
	return &API{engine.API{Base: base, HTTP: engine.NewHTTPClient(), Trace: trace}}
}

// PairResult mirrors the answer of POST /v1/gateway/direct/pair.
type PairResult struct {
	DeviceID      int      `json:"device_id"`
	DeviceToken   string   `json:"device_token"`
	NASPublicKey  string   `json:"nas_public_key"`
	NASAddress    string   `json:"nas_address"`
	ClientAddress string   `json:"client_address"`
	Subnet        string   `json:"subnet"`
	Port          int      `json:"port"`
	Endpoints     []string `json:"endpoints"`
	RemoteURL     string   `json:"remote_url"`
	Keepalive     int      `json:"keepalive"`
	MTU           int      `json:"mtu"`
	STUNServer    string   `json:"stun_server"`
}

// normalizeBase accepts "192.168.1.118", "host:port" or an http(s) URL
// without a path, and returns scheme://host[:port].
func normalizeBase(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasSuffix(s, "://") {
		s = strings.TrimRight(s, "/")
	}
	if s == "" || strings.HasSuffix(s, "://") {
		return "", errors.New("no NAS address given")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q is not a NAS address (use an IP address, or http://host)", s)
	}
	return u.Scheme + "://" + u.Host, nil
}

func (a *API) post(path, authorization string, body interface{}) (int, []byte, error) {
	return a.do(http.MethodPost, path, authorization, body)
}

func (a *API) do(method, path, authorization string, body interface{}) (int, []byte, error) {
	var hdr map[string]string
	if authorization != "" {
		hdr = map[string]string{"Authorization": authorization}
	}
	return a.Do(context.Background(), method, path, hdr, body)
}

// Login signs in with the account's password and returns an access token.
func (a *API) Login(user, pass string) (string, error) {
	status, body, err := a.post("/v1/users/login", "", map[string]string{"username": user, "password": pass})
	if err != nil {
		return "", err
	}
	var out struct {
		Message string `json:"message"`
		Data    struct {
			MFARequired bool `json:"mfa_required"`
			Token       struct {
				AccessToken string `json:"access_token"`
			} `json:"token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(body, &out)
	switch {
	case out.Data.MFARequired:
		return "", errors.New("the NAS asked for a second factor, which it only does away from the home network: pair on the home network")
	case status == http.StatusOK && out.Data.Token.AccessToken != "":
		return out.Data.Token.AccessToken, nil
	case status == http.StatusTooManyRequests:
		return "", errors.New("the NAS is temporarily refusing sign-ins (too many attempts): wait a few minutes and try again")
	case out.Message != "":
		return "", errors.New("sign-in refused: " + out.Message + " (check the user name and password)")
	}
	return "", fmt.Errorf("sign-in failed (HTTP %d)", status)
}

// pairErrors says in words what the pairing codes mean.
var pairErrors = map[string]string{
	"LAN_ONLY":           "pairing only works on the home network",
	"TOKEN_REQUIRED":     "the NAS did not accept the sign-in: sign in again",
	"TOKEN_INVALID":      "the NAS did not accept the sign-in: sign in again (after a password change, sign in with the new password)",
	"KEY_INVALID":        "the NAS rejected this client's key",
	"KEY_EXISTS":         "this client is already paired with the NAS: remove it in the panel's device list first",
	"NO_ADDRESS":         "the NAS already has 253 paired clients: remove one in the panel's device list",
	"DIRECT_OFF":         "remote access is switched off on the NAS: switch it on in Settings → Remote access",
	"DIRECT_UNSUPPORTED": "this NAS's system has no WireGuard, so it cannot accept clients",
	"AUTH_UNAVAILABLE":   "the NAS cannot check accounts right now: try again in a moment",
}

// Pair registers this client's public key with the NAS.
func (a *API) Pair(token, pub, name, platform string) (PairResult, error) {
	status, body, err := a.post("/v1/gateway/direct/pair", token, map[string]string{"public_key": pub, "name": name, "platform": platform})
	if err != nil {
		return PairResult{}, err
	}
	var out struct {
		Message string     `json:"message"`
		Data    PairResult `json:"data"`
	}
	_ = json.Unmarshal(body, &out)
	if status != http.StatusOK {
		if msg, ok := pairErrors[out.Message]; ok {
			return PairResult{}, errors.New(msg)
		}
		return PairResult{}, fmt.Errorf("pairing failed: %s (HTTP %d)", out.Message, status)
	}
	// Whether the rest is usable is for engine.ValidatePairing, in savePairing: a
	// device the NAS registered must be removed again when it is not.
	r := out.Data
	if r.DeviceID <= 0 {
		return PairResult{}, errors.New("the NAS answered, but registered no device")
	}
	return r, nil
}

// RevokeDevice removes a paired device from the NAS (the panel's device list
// uses the same call). It answers HTTP 200 when the device is gone.
func (a *API) RevokeDevice(token string, id int) error {
	status, _, err := a.do(http.MethodDelete, fmt.Sprintf("/v1/users/remote/devices/%d", id), token, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("the NAS answered HTTP %d", status)
	}
	return nil
}

// connectAPI talks to the NAS through its remote address.
func connectAPI(c Config, trace io.Writer) *engine.API {
	// NewHTTPClient refuses redirects: the device credential never follows one.
	return &engine.API{Base: strings.TrimRight(c.RemoteURL, "/"), HTTP: engine.NewHTTPClient(), Trace: trace}
}
