package creds_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"code.rbel.co/rubiojr/cripta/internal/creds"
	"code.rbel.co/rubiojr/cripta/internal/credstest"
)

func client(srv *credstest.Server) *creds.Client {
	return &creds.Client{Socket: srv.Socket, HasTPM2: func() bool { return true }}
}

func TestRoundTrip(t *testing.T) {
	srv := credstest.Start(t)
	c := client(srv)

	blob, err := c.Encrypt(t.Context(), "a.token.cred", []byte("s3cret\x00\xff"))
	require.NoError(t, err)
	require.NoError(t, creds.CheckSealed(blob))

	got, err := c.Decrypt(t.Context(), "a.token.cred", blob)
	require.NoError(t, err)
	assert.Equal(t, []byte("s3cret\x00\xff"), got)
}

// An explicit key type makes the real service ignore the user scope, so
// Encrypt must ask for the scope and nothing else.
func TestEncryptAsksForUserScopeOnly(t *testing.T) {
	srv := credstest.Start(t)
	_, err := client(srv).Encrypt(t.Context(), "n", []byte("x"))
	require.NoError(t, err)

	params := srv.LastParams()
	assert.Equal(t, "user", params["scope"])
	assert.NotContains(t, params, "withKey")
	assert.NotContains(t, params, "uid", "the service must derive the UID from the peer")
}

func TestEncryptRefusesWeakSeals(t *testing.T) {
	tests := []struct {
		name   string
		header creds.Header
		want   error
	}{
		{"host key only", creds.HeaderHostScoped, creds.ErrNoTPM2},
		{"null key", creds.HeaderNull, creds.ErrCorrupt},
		{"system scoped", creds.HeaderHost, creds.ErrCorrupt},
		{"unknown", creds.Header{1, 2, 3}, creds.ErrCorrupt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := credstest.Start(t)
			srv.SealWith(tt.header)
			blob, err := client(srv).Encrypt(t.Context(), "n", []byte("x"))
			require.ErrorIs(t, err, tt.want)
			assert.Empty(t, blob, "a weak credential must not be handed out")
		})
	}
}

func TestEncryptAcceptsEveryScopedTPM2Seal(t *testing.T) {
	for _, h := range []creds.Header{
		creds.HeaderHostTPM2Scoped,
		creds.HeaderHostTPM2PKScoped,
		creds.HeaderHostTPM2ScopedPinnedSRK,
		creds.HeaderHostTPM2PKScopedPinnedSRK,
	} {
		srv := credstest.Start(t)
		srv.SealWith(h)
		_, err := client(srv).Encrypt(t.Context(), "n", []byte("x"))
		assert.NoError(t, err)
	}
}

func TestEncryptWithoutTPMDevice(t *testing.T) {
	srv := credstest.Start(t)
	srv.FailEncrypt("io.systemd.System")
	c := client(srv)

	_, err := c.Encrypt(t.Context(), "n", []byte("x"))
	require.Error(t, err)
	assert.NotErrorIs(t, err, creds.ErrNoTPM2, "with a TPM present the failure is something else")

	c.HasTPM2 = func() bool { return false }
	_, err = c.Encrypt(t.Context(), "n", []byte("x"))
	assert.ErrorIs(t, err, creds.ErrNoTPM2)
}

func TestEncryptTooLarge(t *testing.T) {
	srv := credstest.Start(t)
	_, err := client(srv).Encrypt(t.Context(), "n", make([]byte, creds.MaxPlaintext+1))
	require.ErrorIs(t, err, creds.ErrTooLarge)
	assert.Zero(t, srv.Calls("Encrypt"))

	_, err = client(srv).Encrypt(t.Context(), "n", make([]byte, creds.MaxPlaintext))
	assert.NoError(t, err)
}

// Decrypt must turn away credentials that are not TPM2 sealed without
// even showing them to the service.
func TestDecryptRefusesWeakSealsLocally(t *testing.T) {
	tests := []struct {
		name string
		blob string
		want error
	}{
		{"host key only", credstest.Blob(creds.HeaderHostScoped, "n", []byte("x")), creds.ErrNoTPM2},
		{"null key", credstest.Blob(creds.HeaderNull, "n", []byte("x")), creds.ErrCorrupt},
		{"system scoped", credstest.Blob(creds.HeaderHost, "n", []byte("x")), creds.ErrCorrupt},
		{"empty", "", creds.ErrCorrupt},
		{"short", "QUJD", creds.ErrCorrupt},
		{"not base64", strings.Repeat("!", 64), creds.ErrCorrupt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := credstest.Start(t)
			_, err := client(srv).Decrypt(t.Context(), "n", tt.blob)
			require.ErrorIs(t, err, tt.want)
			assert.Zero(t, srv.Calls("Decrypt"))
		})
	}
}

func TestDecryptForbidsNullKeys(t *testing.T) {
	srv := credstest.Start(t)
	c := client(srv)
	blob, err := c.Encrypt(t.Context(), "n", []byte("x"))
	require.NoError(t, err)
	_, err = c.Decrypt(t.Context(), "n", blob)
	require.NoError(t, err)

	params := srv.LastParams()
	assert.Equal(t, false, params["allowNull"])
	assert.Equal(t, "user", params["scope"])
	assert.Equal(t, "n", params["name"])
}

func TestDecryptNameMismatch(t *testing.T) {
	srv := credstest.Start(t)
	c := client(srv)
	blob, err := c.Encrypt(t.Context(), "one", []byte("x"))
	require.NoError(t, err)

	_, err = c.Decrypt(t.Context(), "two", blob)
	require.ErrorIs(t, err, creds.ErrCorrupt)
	assert.ErrorContains(t, err, "different name")
}

func TestServiceErrors(t *testing.T) {
	tests := []struct {
		varlink string
		corrupt bool
		text    string
	}{
		{"io.systemd.Credentials.BadFormat", true, "not a valid"},
		{"io.systemd.Credentials.BadScope", true, "not scoped to this user"},
		{"io.systemd.Credentials.NullKeyNotAllowed", true, "null key"},
		{"io.systemd.Credentials.KeyBelongsToOtherTPM", true, "another TPM"},
		{"io.systemd.Credentials.NVIndexUnusable", true, "NV index"},
		{"io.systemd.Credentials.TimeMismatch", true, "expired"},
		{"io.systemd.Credentials.TPMInDictionaryLockout", false, "lockout"},
		{"io.systemd.Credentials.UnexpectedPCRState", false, "PCR"},
		{"org.varlink.service.PermissionDenied", false, "permission denied"},
		{"com.example.Surprise", false, "com.example.Surprise"},
	}
	for _, tt := range tests {
		t.Run(tt.varlink, func(t *testing.T) {
			srv := credstest.Start(t)
			c := client(srv)
			blob, err := c.Encrypt(t.Context(), "n", []byte("x"))
			require.NoError(t, err)

			srv.FailDecrypt(tt.varlink)
			_, err = c.Decrypt(t.Context(), "n", blob)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.text)
			assert.Equal(t, tt.corrupt, errors.Is(err, creds.ErrCorrupt))
		})
	}
}

func TestUnavailable(t *testing.T) {
	c := &creds.Client{Socket: filepath.Join(t.TempDir(), "nope.sock")}

	assert.ErrorIs(t, c.Ping(t.Context()), creds.ErrUnavailable)
	_, err := c.Encrypt(t.Context(), "n", []byte("x"))
	assert.ErrorIs(t, err, creds.ErrUnavailable)
	assert.NotErrorIs(t, err, creds.ErrNoTPM2, "a missing service says nothing about the TPM")
}

func TestPing(t *testing.T) {
	srv := credstest.Start(t)
	assert.NoError(t, client(srv).Ping(t.Context()))
}

func TestSystemErrors(t *testing.T) {
	srv := credstest.Start(t)
	c := client(srv)
	blob, err := c.Encrypt(t.Context(), "n", []byte("x"))
	require.NoError(t, err)

	// What the service says when AES-GCM authentication fails.
	srv.FailDecryptErrno("EBADMSG")
	_, err = c.Decrypt(t.Context(), "n", blob)
	require.ErrorIs(t, err, creds.ErrCorrupt)
	assert.ErrorContains(t, err, "failed authentication")

	srv.FailDecryptErrno("EIO")
	_, err = c.Decrypt(t.Context(), "n", blob)
	require.Error(t, err)
	assert.NotErrorIs(t, err, creds.ErrCorrupt)
	assert.ErrorContains(t, err, "EIO")

	srv.FailDecryptErrno("")
	_, err = c.Decrypt(t.Context(), "n", blob)
	assert.ErrorContains(t, err, "errno 1")
}

// mute accepts connections and never answers. It reports each accept.
func mute(t *testing.T) (socket string, accepted <-chan struct{}) {
	t.Helper()
	socket = filepath.Join(t.TempDir(), "mute.sock")
	ln, err := net.Listen("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	ch := make(chan struct{}, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
			ch <- struct{}{}
		}
	}()
	return socket, ch
}

func TestCanceledMidCall(t *testing.T) {
	socket, accepted := mute(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := (&creds.Client{Socket: socket}).Encrypt(ctx, "n", []byte("x"))
		done <- err
	}()
	<-accepted // the call is now waiting for a reply that never comes
	cancel()
	assert.ErrorIs(t, <-done, context.Canceled)
}

func TestCanceledBeforeCall(t *testing.T) {
	socket, _ := mute(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := (&creds.Client{Socket: socket}).Decrypt(ctx, "n",
		credstest.Blob(creds.HeaderHostTPM2Scoped, "n", nil))
	assert.ErrorIs(t, err, context.Canceled)
}

func TestConnectionClosedEarly(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "hangup.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(conn).ReadBytes(0)
			conn.Close()
		}
	}()
	_, err = (&creds.Client{Socket: sock, HasTPM2: func() bool { return true }}).
		Encrypt(t.Context(), "n", []byte("x"))
	require.ErrorIs(t, err, creds.ErrUnavailable)
	assert.ErrorContains(t, err, "closed before a complete reply")
}

func TestGarbageReply(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "garbage.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(conn).ReadBytes(0)
			_, _ = conn.Write([]byte("not json\x00"))
			conn.Close()
		}
	}()
	_, err = (&creds.Client{Socket: sock, HasTPM2: func() bool { return true }}).
		Encrypt(t.Context(), "n", []byte("x"))
	assert.ErrorContains(t, err, "bad reply")
}

func TestDescribe(t *testing.T) {
	assert.Contains(t, creds.Describe(credstest.Blob(creds.HeaderHostTPM2ScopedPinnedSRK, "n", nil)), "TPM2")
	assert.Contains(t, creds.Describe(credstest.Blob(creds.HeaderHostScoped, "n", nil)), "no TPM2")
	assert.Contains(t, creds.Describe(credstest.Blob(creds.HeaderNull, "n", nil)), "not encrypted")
	assert.Contains(t, creds.Describe(base64.StdEncoding.EncodeToString(make([]byte, 32))), "unknown key type")
	assert.Equal(t, "unknown", creds.Describe("x"))
}
