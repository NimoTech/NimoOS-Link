package engine

import (
	"encoding/json"
	"fmt"
	"io"
)

const hidden = "<hidden>"

// Secret holds a credential (the device token, the WireGuard private key).
// Printed with any fmt verb or marshalled to JSON it is "<hidden>"; only
// Reveal gives the value. It is kept behind a pointer, so that even a Secret
// in an unexported field, which fmt prints without asking it, shows an
// address and not the credential.
type Secret struct{ p *string }

func NewSecret(s string) Secret { return Secret{&s} }

// Reveal returns the credential, for the one place that must send it.
func (s Secret) Reveal() string {
	if s.p == nil {
		return ""
	}
	return *s.p
}

func (s Secret) IsZero() bool { return s.Reveal() == "" }

func (s Secret) String() string                { return hidden }
func (s Secret) GoString() string              { return hidden }
func (s Secret) Format(f fmt.State, verb rune) { _, _ = io.WriteString(f, hidden) }

func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(hidden) }

// UnmarshalJSON takes a plain JSON string.
func (s *Secret) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*s = NewSecret(v)
	return nil
}
