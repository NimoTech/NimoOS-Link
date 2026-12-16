package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A credential printed or marshalled by mistake shows as <hidden>, never as
// itself.
func TestSecretNeverPrinted(t *testing.T) {
	const raw = "tok-SENTINEL-0123456789"
	v := struct {
		Name  string
		Token Secret
		Ptr   *Secret
	}{"x", NewSecret(raw), func() *Secret { s := NewSecret(raw); return &s }()}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(b, &decoded); err != nil || decoded["Token"] != "<hidden>" || decoded["Ptr"] != "<hidden>" {
		t.Fatalf("json %s: %v %v", b, decoded, err)
	}
	if strings.Contains(string(b), raw) {
		t.Errorf("json shows the secret: %s", b)
	}
	outs := map[string]string{"json decoded": fmt.Sprint(decoded)}
	for _, verb := range []string{"%v", "%s", "%+v", "%#v", "%q", "%x"} {
		outs[verb] = fmt.Sprintf(verb, v)
		outs[verb+" alone"] = fmt.Sprintf(verb, v.Token)
	}
	for how, out := range outs {
		if strings.Contains(out, raw) || strings.Contains(out, fmt.Sprintf("%x", raw)) {
			t.Errorf("%s shows the secret: %s", how, out)
		}
		if !strings.Contains(out, "<hidden>") {
			t.Errorf("%s does not say <hidden>: %s", how, out)
		}
	}
	if v.Token.Reveal() != raw {
		t.Fatalf("Reveal %q", v.Token.Reveal())
	}
	var back Secret
	if err := json.Unmarshal([]byte(`"abc"`), &back); err != nil || back.Reveal() != "abc" {
		t.Fatalf("unmarshal: %q %v", back.Reveal(), err)
	}
	if err := json.Unmarshal([]byte(`5`), &back); err == nil {
		t.Fatal("a number was taken for a secret")
	}
	if (Secret{}).Reveal() != "" || !(Secret{}).IsZero() || NewSecret("a").IsZero() {
		t.Fatal("zero value")
	}
}

func TestRepairErrorIs(t *testing.T) {
	var err error = &RepairError{Code: "CLIENT_INVALID"}
	if !errors.Is(err, ErrDeviceRemoved) {
		t.Fatal("a RepairError is not ErrDeviceRemoved")
	}
	if err.Error() != ErrDeviceRemoved.Error() {
		t.Fatalf("text %q, want the command line's %q", err, ErrDeviceRemoved)
	}
	var re *RepairError
	if !errors.As(fmt.Errorf("wrapped: %w", err), &re) || re.Code != "CLIENT_INVALID" {
		t.Fatalf("As: %+v", re)
	}
}
