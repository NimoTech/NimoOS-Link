package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
)

// API talks to the NAS over HTTP: connect through its remote address here;
// the command line's pairing calls through its home address.
type API struct {
	Base      string
	HTTP      *http.Client
	Trace     io.Writer // nil: quiet
	UserAgent string    // "": Go's
}

// NewHTTPClient returns the client used against the NAS. It never follows a
// redirect: the NAS answers its own address, and a redirect would send the
// credentials somewhere else.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// secretFields never appear in a trace.
var secretFields = map[string]bool{"password": true, "access_token": true, "refresh_token": true, "device_token": true, "token": true, "challenge": true, "check_key": true}

// Redact hides the credentials in a decoded JSON value, for a trace.
func Redact(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		out := map[string]interface{}{}
		for k, val := range x {
			if secretFields[k] {
				if _, isMap := val.(map[string]interface{}); !isMap {
					out[k] = hidden
					continue
				}
			}
			out[k] = Redact(val)
		}
		return out
	case []interface{}:
		for i := range x {
			x[i] = Redact(x[i])
		}
	}
	return v
}

func (a *API) trace(format string, args ...interface{}) {
	if a.Trace != nil {
		fmt.Fprintf(a.Trace, format+"\n", args...)
	}
}

func (a *API) traceJSON(prefix string, raw []byte) {
	if a.Trace == nil {
		return
	}
	var v interface{}
	if json.Unmarshal(raw, &v) != nil {
		a.trace("%s <%d bytes, not JSON>", prefix, len(raw))
		return
	}
	b, _ := json.Marshal(Redact(v))
	a.trace("%s %s", prefix, b)
}

// Do sends a request with extra headers (never traced: they carry
// credentials) and a JSON body (traced with the credentials hidden). A
// redirect is an error. It gives up when ctx ends.
func (a *API) Do(ctx context.Context, method, path string, hdr map[string]string, body interface{}) (int, []byte, error) {
	var raw []byte
	var rd io.Reader
	if body != nil {
		raw, _ = json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.Base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.UserAgent != "" {
		req.Header.Set("User-Agent", a.UserAgent)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	a.trace("> %s %s", method, path)
	if body != nil {
		a.traceJSON(">", raw)
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		a.trace("< %v", err)
		return 0, nil, fmt.Errorf("cannot reach the NAS at %s: %w", a.Base, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	a.trace("< %d", resp.StatusCode)
	a.traceJSON("<", out)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, out, fmt.Errorf("the NAS at %s answered with a redirect (HTTP %d); give its own address (an IP address, or http://host)", a.Base, resp.StatusCode)
	}
	return resp.StatusCode, out, nil
}

var (
	ErrNoConnect     = errors.New("this NAS does not offer direct connections from outside yet (older NimoOS)")
	ErrDirectOff     = errors.New("remote access or direct connection is off on the NAS")
	ErrDeviceRemoved = errors.New("this device was removed from the NAS: pair it again at home")
)

// RepairError: the NAS no longer accepts this device's credential (it was
// removed, or the password changed). Nothing helps but pairing again. It is
// ErrDeviceRemoved, with the reason: connect's 401 code (CLIENT_INVALID,
// TOKEN_INVALID, TOKEN_REQUIRED) or RELAY_STATUS_1.
type RepairError struct{ Code string }

func (e *RepairError) Error() string { return ErrDeviceRemoved.Error() }
func (e *RepairError) Unwrap() error { return ErrDeviceRemoved }

// repairCode: the code of connect's 401 answer. Another (or none) is taken
// for the gate's CLIENT_INVALID: the credential was not accepted.
func repairCode(message string) string {
	switch message {
	case "CLIENT_INVALID", "TOKEN_INVALID", "TOKEN_REQUIRED":
		return message
	}
	return "CLIENT_INVALID"
}

type ConnectResult struct {
	Session      string             `json:"session"`
	CheckKey     string             `json:"check_key"`
	ExpiresIn    int                `json:"expires_in"`
	NASPublicKey string             `json:"nas_public_key"`
	Candidates   []direct.Candidate `json:"candidates"`
}

// Connect asks the NAS (through its remote address) for a session and its
// addresses, offering ours. The device credential goes in X-NimoLink-Device.
func (a *API) Connect(ctx context.Context, deviceToken Secret, cands []direct.Candidate) (ConnectResult, error) {
	if cands == nil {
		cands = []direct.Candidate{}
	}
	status, body, err := a.Do(ctx, http.MethodPost, "/v1/gateway/direct/connect",
		map[string]string{"X-NimoLink-Device": deviceToken.Reveal()}, map[string]interface{}{"candidates": cands})
	if err != nil {
		return ConnectResult{}, err
	}
	var env struct {
		Message string        `json:"message"`
		Data    ConnectResult `json:"data"`
	}
	jsonErr := json.Unmarshal(body, &env)
	switch {
	case status == http.StatusOK && jsonErr == nil:
		return env.Data, nil
	case status == http.StatusNotFound && env.Message == "DIRECT_OFF":
		return ConnectResult{}, ErrDirectOff
	case status == http.StatusNotFound:
		return ConnectResult{}, ErrNoConnect
	// an older NAS: its gate does not know the device header
	case status == http.StatusForbidden && env.Message == "REMOTE_AUTH_REQUIRED":
		return ConnectResult{}, ErrNoConnect
	// the gate (CLIENT_INVALID) or the handler (TOKEN_INVALID): removed
	case status == http.StatusUnauthorized:
		return ConnectResult{}, &RepairError{Code: repairCode(env.Message)}
	}
	return ConnectResult{}, &StatusError{Status: status, Message: env.Message}
}

// OpenSession calls connect and accepts the answer only from the paired NAS
// (its key) with a usable check key, which it returns decoded.
func OpenSession(ctx context.Context, api *API, c Config, cands []direct.Candidate) (ConnectResult, []byte, error) {
	res, err := api.Connect(ctx, c.DeviceToken, cands)
	if err != nil {
		return ConnectResult{}, nil, err
	}
	if err := CheckNASKey(c.NASPublicKey, res.NASPublicKey); err != nil {
		return ConnectResult{}, nil, err
	}
	key, err := base64.RawURLEncoding.DecodeString(res.CheckKey)
	if err != nil || len(key) == 0 {
		return ConnectResult{}, nil, errors.New("connect: unusable check key")
	}
	return res, key, nil
}
