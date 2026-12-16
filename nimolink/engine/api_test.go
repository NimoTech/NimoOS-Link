package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NimoTech/NimoOS-Link/nimolink/direct"
)

func TestConnect(t *testing.T) {
	var gotHdr, gotAuth string
	var gotBody map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/gateway/direct/connect" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		gotHdr, gotAuth = r.Header.Get("X-NimoLink-Device"), r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&gotBody)
		w.Write([]byte(`{"success":200,"message":"ok","data":{"session":"s","check_key":"a2V5","expires_in":60,"nas_public_key":"pk","candidates":[{"type":"stun","addr":"203.0.113.7:51446"}]}}`))
	}))
	defer srv.Close()
	api := &API{Base: srv.URL, HTTP: srv.Client()}
	res, err := api.Connect(context.Background(), NewSecret("devtok"), []direct.Candidate{{Type: "lan", Addr: "192.168.43.5:40000"}})
	if err != nil {
		t.Fatal(err)
	}
	if gotHdr != "devtok" || gotAuth != "" {
		t.Fatalf("headers: device=%q authorization=%q", gotHdr, gotAuth)
	}
	if res.Session != "s" || res.CheckKey != "a2V5" || len(res.Candidates) != 1 || res.Candidates[0].Addr != "203.0.113.7:51446" {
		t.Fatalf("%+v", res)
	}
	if c, _ := gotBody["candidates"].([]interface{}); len(c) != 1 {
		t.Fatalf("body %v", gotBody)
	}
}

func TestConnectErrors(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{
		{404, "404 page not found", ErrNoConnect},
		{404, `{"success":404,"message":"DIRECT_OFF"}`, ErrDirectOff},
		{401, `{"success":401,"message":"TOKEN_INVALID"}`, ErrDeviceRemoved},
		{401, `{"success":401,"message":"TOKEN_REQUIRED"}`, ErrDeviceRemoved},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			w.Write([]byte(c.body))
		}))
		_, err := (&API{Base: srv.URL, HTTP: srv.Client()}).Connect(context.Background(), NewSecret("t"), nil)
		srv.Close()
		if !errors.Is(err, c.want) {
			t.Errorf("%d %s: %v, want %v", c.status, c.body, err, c.want)
		}
	}
}

func TestTraceHidesTheCheckKey(t *testing.T) {
	if v := Redact(map[string]interface{}{"check_key": "secret"}); v.(map[string]interface{})["check_key"] == "secret" {
		t.Fatal("check_key in the trace")
	}
}

// What a NAS really answers through its remote address: the gate speaks first.
func TestConnectErrorsFromTheGate(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{
		{401, `{"code":"CLIENT_INVALID","message":"CLIENT_INVALID","success":401}`, ErrDeviceRemoved},
		{403, `{"code":"REMOTE_AUTH_REQUIRED","message":"REMOTE_AUTH_REQUIRED","success":403}`, ErrNoConnect}, // an older NAS
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			w.Write([]byte(c.body))
		}))
		_, err := (&API{Base: srv.URL, HTTP: srv.Client()}).Connect(context.Background(), NewSecret("t"), nil)
		srv.Close()
		if !errors.Is(err, c.want) {
			t.Errorf("%d %s: %v, want %v", c.status, c.body, err, c.want)
		}
	}
}

// The device credential never follows a redirect to another host.
func TestConnectDoesNotFollowRedirects(t *testing.T) {
	leaked := make(chan string, 1)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked <- r.Header.Get("X-NimoLink-Device")
	}))
	defer other.Close()
	nas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer nas.Close()
	_, err := (&API{Base: nas.URL, HTTP: NewHTTPClient()}).Connect(context.Background(), NewSecret("devtok"), nil)
	if err == nil {
		t.Fatal("a redirect was taken for an answer")
	}
	select {
	case h := <-leaked:
		t.Fatalf("followed the redirect; the other host got %q", h)
	default:
	}
}

func TestOpenSessionChecksTheNASKey(t *testing.T) {
	paired := base64.StdEncoding.EncodeToString(make([]byte, 32))
	other := make([]byte, 32)
	other[0] = 1
	answer := func(key string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"success":200,"message":"ok","data":{"session":"s","check_key":"a2V5","expires_in":60,"nas_public_key":"` + key + `","candidates":[]}}`))
		}))
	}
	srv := answer(paired)
	defer srv.Close()
	res, key, err := OpenSession(context.Background(), &API{Base: srv.URL, HTTP: srv.Client()}, Config{DeviceToken: NewSecret("t"), NASPublicKey: paired}, nil)
	if err != nil || res.Session != "s" || string(key) != "key" {
		t.Fatalf("paired NAS: %+v %q %v", res, key, err)
	}
	srv2 := answer(base64.StdEncoding.EncodeToString(other))
	defer srv2.Close()
	if _, _, err := OpenSession(context.Background(), &API{Base: srv2.URL, HTTP: srv2.Client()}, Config{DeviceToken: NewSecret("t"), NASPublicKey: paired}, nil); !errors.Is(err, ErrNASKeyChanged) {
		t.Fatalf("another NAS: %v, want ErrNASKeyChanged", err)
	}
}

// A 401 says why: the code the App shows (repair_required) comes from it.
func TestConnect401Code(t *testing.T) {
	for body, want := range map[string]string{
		`{"code":"CLIENT_INVALID","message":"CLIENT_INVALID","success":401}`: "CLIENT_INVALID",
		`{"success":401,"message":"TOKEN_INVALID"}`:                          "TOKEN_INVALID",
		`{"success":401,"message":"TOKEN_REQUIRED"}`:                         "TOKEN_REQUIRED",
		`{"success":401,"message":"SOMETHING_NEW"}`:                          "CLIENT_INVALID",
		`not json`: "CLIENT_INVALID",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(401)
			w.Write([]byte(body))
		}))
		_, err := (&API{Base: srv.URL, HTTP: srv.Client()}).Connect(context.Background(), NewSecret("t"), nil)
		srv.Close()
		var re *RepairError
		if !errors.As(err, &re) || re.Code != want {
			t.Errorf("%s: %v (%+v), want code %s", body, err, re, want)
		}
	}
}
