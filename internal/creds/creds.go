// Package creds talks to systemd's credential service over varlink
// (io.systemd.Credentials), the same service systemd-creds(1) uses when run
// unprivileged. It seals data in user scope with the host key and the TPM2,
// and refuses anything weaker.
package creds

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultSocket is where systemd-creds.socket listens.
const DefaultSocket = "/run/systemd/io.systemd.Credentials"

// MaxPlaintext is the largest payload systemd accepts in one credential.
const MaxPlaintext = 1024 * 1024

// maxReply bounds what is read back from the service: the largest
// plaintext, Base64 encoded twice over, with room for the JSON around it.
const maxReply = 4 * MaxPlaintext

var (
	// ErrUnavailable means the credential service could not be reached.
	ErrUnavailable = errors.New("systemd credential service unavailable")
	// ErrNoTPM2 means the data could not be sealed with the TPM2, or a
	// credential was not sealed with it.
	ErrNoTPM2 = errors.New("TPM2 sealing unavailable")
	// ErrCorrupt means a credential is malformed, was renamed or altered,
	// or belongs to another user, host or TPM.
	ErrCorrupt = errors.New("credential cannot be trusted")
	// ErrTooLarge means the plaintext exceeds MaxPlaintext.
	ErrTooLarge = errors.New("secret too large")
)

// Client seals and unseals credentials for the calling user.
type Client struct {
	// Socket is the varlink socket path. Empty means DefaultSocket.
	Socket string
	// HasTPM2 reports whether the host has a TPM2 device. It only shapes
	// error messages; nil means probe sysfs.
	HasTPM2 func() bool
}

func (c *Client) socket() string {
	if c.Socket != "" {
		return c.Socket
	}
	return DefaultSocket
}

func (c *Client) hasTPM2() bool {
	if c.HasTPM2 != nil {
		return c.HasTPM2()
	}
	return HasTPM2()
}

// HasTPM2 reports whether the kernel exposes a TPM 2.0 device.
func HasTPM2() bool {
	versions, _ := filepath.Glob("/sys/class/tpm/tpm*/tpm_version_major")
	for _, v := range versions {
		if b, err := os.ReadFile(v); err == nil && strings.TrimSpace(string(b)) == "2" {
			return true
		}
	}
	return false
}

// Ping checks that the service accepts connections.
func (c *Client) Ping(ctx context.Context) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	return conn.Close()
}

// Encrypt seals plaintext under name and returns the Base64 credential.
// The result is always bound to the TPM2: if the service produces anything
// else, Encrypt fails with ErrNoTPM2 and the blob is discarded.
func (c *Client) Encrypt(ctx context.Context, name string, plaintext []byte) (string, error) {
	if len(plaintext) > MaxPlaintext {
		return "", fmt.Errorf("%w: %d bytes, limit is %d", ErrTooLarge, len(plaintext), MaxPlaintext)
	}
	// No withKey here. In user scope the service then picks host key +
	// TPM2 when a TPM2 is usable and the host key alone otherwise, and the
	// header check below rejects the latter. An explicit withKey would
	// yield a system-scoped credential, whatever scope says.
	params := map[string]any{
		"name":  name,
		"data":  base64.StdEncoding.EncodeToString(plaintext),
		"scope": "user",
	}
	var reply struct {
		Blob string `json:"blob"`
	}
	err := c.call(ctx, "io.systemd.Credentials.Encrypt", params, &reply)
	if err != nil {
		if !errors.Is(err, ErrUnavailable) && !c.hasTPM2() {
			return "", fmt.Errorf("%w: no TPM2 device found (%v)", ErrNoTPM2, err)
		}
		return "", fmt.Errorf("encrypt: %w", err)
	}
	switch err := CheckSealed(reply.Blob); {
	case errors.Is(err, ErrNoTPM2):
		return "", fmt.Errorf("%w: the service fell back to the host key alone, so it has no TPM2 it can use", ErrNoTPM2)
	case err != nil:
		return "", fmt.Errorf("encrypt: service returned an unusable credential: %w", err)
	}
	return reply.Blob, nil
}

// Decrypt unseals a Base64 credential stored under name. It refuses blobs
// that are not bound to the TPM2 before contacting the service.
func (c *Client) Decrypt(ctx context.Context, name, blob string) ([]byte, error) {
	if err := CheckSealed(blob); err != nil {
		return nil, err
	}
	params := map[string]any{
		"name":      name,
		"blob":      blob,
		"scope":     "user",
		"allowNull": false,
	}
	var reply struct {
		Data string `json:"data"`
	}
	if err := c.call(ctx, "io.systemd.Credentials.Decrypt", params, &reply); err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	data, err := base64.StdEncoding.DecodeString(reply.Data)
	if err != nil {
		return nil, fmt.Errorf("decrypt: bad reply from service: %v", err)
	}
	return data, nil
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.socket())
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return conn, nil
}

// call makes one varlink method call on a fresh connection. Messages are
// JSON objects terminated by a NUL byte.
func (c *Client) call(ctx context.Context, method string, params, out any) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	req, err := json.Marshal(map[string]any{"method": method, "parameters": params})
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(req, 0)); err != nil {
		return ioError(ctx, err)
	}
	raw, err := bufio.NewReader(io.LimitReader(conn, maxReply)).ReadBytes(0)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = errors.New("connection closed before a complete reply")
		}
		return ioError(ctx, err)
	}
	var msg struct {
		Error      string          `json:"error"`
		Parameters json.RawMessage `json:"parameters"`
	}
	if err := json.Unmarshal(raw[:len(raw)-1], &msg); err != nil {
		return fmt.Errorf("bad reply from service: %v", err)
	}
	if msg.Error != "" {
		return newVarlinkError(msg.Error, msg.Parameters)
	}
	if err := json.Unmarshal(msg.Parameters, out); err != nil {
		return fmt.Errorf("bad reply from service: %v", err)
	}
	return nil
}

func ioError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

// varlinkError is an error reply from the service.
type varlinkError struct {
	Name      string
	Parameter string // org.varlink.service.InvalidParameter
	ErrnoName string // io.systemd.System
	kind      error  // sentinel this maps to, if any
	text      string
}

func (e *varlinkError) Error() string { return e.text }
func (e *varlinkError) Unwrap() error { return e.kind }

// credentialErrors maps the service's own errors to a message and to
// whether they mean the credential itself is bad.
var credentialErrors = map[string]struct {
	corrupt bool
	text    string
}{
	"BadFormat":              {true, "not a valid encrypted credential"},
	"NameMismatch":           {true, "credential was sealed under a different name"},
	"BadScope":               {true, "credential is not scoped to this user"},
	"NullKeyNotAllowed":      {true, "credential is not encrypted (null key)"},
	"KeyBelongsToOtherTPM":   {true, "credential was sealed by another TPM"},
	"NVIndexUnusable":        {true, "credential refers to a TPM NV index this system lacks"},
	"TimeMismatch":           {true, "credential is expired or not yet valid"},
	"TPMInDictionaryLockout": {false, "the TPM is in dictionary-attack lockout; wait or reset it with tpm2_dictionarylockout"},
	"UnexpectedPCRState":     {false, "TPM PCR policy not satisfied (UnexpectedPCRState)"},
	"PCRsKeptChanging":       {false, "TPM PCR policy not satisfied (PCRsKeptChanging)"},
	"CantFindPCRSignature":   {false, "TPM PCR policy not satisfied (CantFindPCRSignature)"},
}

func newVarlinkError(name string, params json.RawMessage) *varlinkError {
	e := &varlinkError{Name: name}
	var p struct {
		Parameter string `json:"parameter"`
		ErrnoName string `json:"errnoName"`
		Errno     int    `json:"errno"`
	}
	_ = json.Unmarshal(params, &p)
	e.Parameter, e.ErrnoName = p.Parameter, p.ErrnoName

	if known, ok := credentialErrors[strings.TrimPrefix(name, "io.systemd.Credentials.")]; ok {
		e.text = known.text
		if known.corrupt {
			e.kind = ErrCorrupt
		}
		return e
	}
	switch name {
	case "io.systemd.System":
		e.text = systemErrorText(p.ErrnoName, p.Errno, &e.kind)
	case "org.varlink.service.InvalidParameter":
		e.text = fmt.Sprintf("service rejected parameter %q", p.Parameter)
	case "org.varlink.service.PermissionDenied", "io.systemd.InteractiveAuthenticationRequired":
		e.text = "permission denied by the credential service"
	default:
		e.text = "service error " + name
	}
	return e
}

func systemErrorText(errnoName string, errno int, kind *error) string {
	switch errnoName {
	case "EBADMSG":
		// AES-GCM authentication failed: wrong user, wrong host key, or
		// modified ciphertext.
		*kind = ErrCorrupt
		return "credential failed authentication (other user or host, or modified)"
	case "":
		return fmt.Sprintf("service failed with errno %d", errno)
	}
	return "service failed with " + errnoName
}
