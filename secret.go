package cripta

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Kind says what a secret is. The built-in kinds have constructors; any
// other lowercase word works for application-specific secrets.
type Kind string

const (
	KindToken  Kind = "token"  // service or API token
	KindLogin  Kind = "login"  // username and password
	KindSSH    Kind = "ssh"    // SSH key pair
	KindWiFi   Kind = "wifi"   // Wi-Fi network key
	KindSecret Kind = "secret" // anything else
)

// Field names used by the built-in kinds.
const (
	FieldToken      = "token"
	FieldUsername   = "username"
	FieldPassword   = "password"
	FieldURL        = "url"
	FieldPrivateKey = "private_key"
	FieldPublicKey  = "public_key"
	FieldPassphrase = "passphrase"
	FieldSSID       = "ssid"
	FieldPSK        = "psk"
	FieldValue      = "value"
)

// Secret is a kind plus named fields. Values may hold arbitrary bytes.
//
// A Secret never prints its values: fmt verbs and slog show the kind and
// the field names only.
type Secret struct {
	Kind   Kind
	Fields map[string]string
}

// Token returns a service token.
func Token(token string) Secret {
	return Secret{Kind: KindToken, Fields: map[string]string{FieldToken: token}}
}

// Login returns a username and password pair.
func Login(username, password string) Secret {
	return Secret{Kind: KindLogin, Fields: map[string]string{
		FieldUsername: username,
		FieldPassword: password,
	}}
}

// SSHKey returns an SSH key pair. publicKey may be empty.
func SSHKey(privateKey, publicKey string) Secret {
	s := Secret{Kind: KindSSH, Fields: map[string]string{FieldPrivateKey: privateKey}}
	if publicKey != "" {
		s.Fields[FieldPublicKey] = publicKey
	}
	return s
}

// WiFi returns the key of a Wi-Fi network.
func WiFi(ssid, psk string) Secret {
	return Secret{Kind: KindWiFi, Fields: map[string]string{FieldSSID: ssid, FieldPSK: psk}}
}

// Generic returns a secret of no particular kind with a single value.
func Generic(value string) Secret {
	return Secret{Kind: KindSecret, Fields: map[string]string{FieldValue: value}}
}

// With returns a copy of s with field set, for extras such as a URL or a
// key passphrase:
//
//	cripta.Login("me", "hunter2").With(cripta.FieldURL, "https://example.com")
func (s Secret) With(field, value string) Secret {
	fields := make(map[string]string, len(s.Fields)+1)
	maps.Copy(fields, s.Fields)
	fields[field] = value
	return Secret{Kind: s.Kind, Fields: fields}
}

// Field returns the value of a field, or "" if it is not set.
func (s Secret) Field(name string) string { return s.Fields[name] }

// Value returns the field that matters most for the secret's kind: the
// token, the password, the private key, the Wi-Fi key, or "value" for
// other kinds.
func (s Secret) Value() string { return s.Fields[s.Kind.Primary()] }

// Primary names the field Secret.Value returns for the kind.
func (k Kind) Primary() string {
	switch k {
	case KindToken:
		return FieldToken
	case KindLogin:
		return FieldPassword
	case KindSSH:
		return FieldPrivateKey
	case KindWiFi:
		return FieldPSK
	}
	return FieldValue
}

// String describes the secret without revealing any value.
func (s Secret) String() string {
	return fmt.Sprintf("cripta.Secret{%s: %s}", s.Kind, strings.Join(s.fieldNames(), ", "))
}

// GoString keeps %#v from printing values.
func (s Secret) GoString() string { return s.String() }

// LogValue keeps slog from printing values.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.String()) }

func (s Secret) fieldNames() []string { return slices.Sorted(maps.Keys(s.Fields)) }

var (
	kindRE  = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)
	fieldRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// Validate reports whether the secret can be stored: a lowercase kind and
// at least one field, with field names of lowercase letters, digits and
// underscores. Set checks this too.
func (s Secret) Validate() error {
	if !kindRE.MatchString(string(s.Kind)) {
		return fmt.Errorf("%w: kind %q: want a lowercase word such as %q", ErrInvalid, s.Kind, KindToken)
	}
	if len(s.Fields) == 0 {
		return fmt.Errorf("%w: secret has no fields", ErrInvalid)
	}
	for name := range s.Fields {
		if !fieldRE.MatchString(name) {
			return fmt.Errorf("%w: field name %q: want lowercase letters, digits and underscores", ErrInvalid, name)
		}
	}
	return nil
}

// envelope is the plaintext sealed inside each credential. Name and kind
// are repeated here so a file moved or renamed within the store is caught.
type envelope struct {
	V      int               `json:"v"`
	Name   string            `json:"name"`
	Kind   Kind              `json:"kind"`
	Fields map[string]string `json:"fields,omitempty"`
	// Binary holds the values that are not valid UTF-8, which JSON strings
	// cannot carry.
	Binary map[string][]byte `json:"binary,omitempty"`
}

const envelopeVersion = 1

func seal(name string, s Secret) ([]byte, error) {
	env := envelope{V: envelopeVersion, Name: name, Kind: s.Kind}
	env.Fields, env.Binary = splitFields(s.Fields)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func unseal(data []byte, name string, kind Kind) (Secret, error) {
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return Secret{}, fmt.Errorf("%w: payload is not a cripta secret", ErrCorrupt)
	}
	if env.V != envelopeVersion {
		return Secret{}, fmt.Errorf("%w: unsupported format version %d", ErrCorrupt, env.V)
	}
	if env.Name != name || env.Kind != kind {
		return Secret{}, fmt.Errorf("%w: file holds %s %q, expected %s %q",
			ErrCorrupt, env.Kind, env.Name, kind, name)
	}
	return Secret{Kind: env.Kind, Fields: joinFields(env.Fields, env.Binary)}, nil
}

// splitFields separates the values JSON strings can carry from those that
// are not valid UTF-8, which go out as Base64.
func splitFields(fields map[string]string) (text map[string]string, binary map[string][]byte) {
	for field, value := range fields {
		if utf8.ValidString(value) {
			if text == nil {
				text = map[string]string{}
			}
			text[field] = value
			continue
		}
		if binary == nil {
			binary = map[string][]byte{}
		}
		binary[field] = []byte(value)
	}
	return text, binary
}

// joinFields is the inverse of splitFields.
func joinFields(text map[string]string, binary map[string][]byte) map[string]string {
	fields := make(map[string]string, len(text)+len(binary))
	maps.Copy(fields, text)
	for field, value := range binary {
		fields[field] = string(value)
	}
	return fields
}

// secretJSON is how a Secret travels as JSON.
type secretJSON struct {
	Kind   Kind              `json:"kind"`
	Fields map[string]string `json:"fields,omitempty"`
	Binary map[string][]byte `json:"binary,omitempty"`
}

// MarshalJSON encodes the secret, values included, as
// {"kind":…,"fields":{…}}. Values that are not valid UTF-8 go in a
// separate "binary" object as Base64, so every secret survives the trip.
func (s Secret) MarshalJSON() ([]byte, error) {
	out := secretJSON{Kind: s.Kind}
	out.Fields, out.Binary = splitFields(s.Fields)
	return json.Marshal(out)
}

// UnmarshalJSON decodes what MarshalJSON writes. It does not validate:
// call Validate on secrets from sources you do not control.
func (s *Secret) UnmarshalJSON(data []byte) error {
	var in secretJSON
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	for field := range in.Binary {
		if _, dup := in.Fields[field]; dup {
			return fmt.Errorf("%w: field %q is both text and binary", ErrInvalid, field)
		}
	}
	s.Kind, s.Fields = in.Kind, joinFields(in.Fields, in.Binary)
	return nil
}
