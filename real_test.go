package cripta_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"code.rbel.co/rubiojr/cripta"
)

// TestReal runs against the host's systemd credential service and TPM2.
// It skips where there is none, and fails where CRIPTA_TEST_REAL=1 says
// there must be one.
func TestReal(t *testing.T) {
	store, err := cripta.Open(cripta.WithDir(filepath.Join(t.TempDir(), "store")))
	require.NoError(t, err)

	err = store.Set(t.Context(), "probe", cripta.Token("probe"))
	if errors.Is(err, cripta.ErrUnavailable) || errors.Is(err, cripta.ErrNoTPM2) {
		if os.Getenv("CRIPTA_TEST_REAL") == "1" {
			t.Fatalf("CRIPTA_TEST_REAL=1 but this host cannot seal: %v", err)
		}
		t.Skipf("no usable systemd credential service with TPM2 here: %v", err)
	}
	require.NoError(t, err)

	t.Run("RoundTrip", func(t *testing.T) { testRealRoundTrip(t, store) })
	t.Run("Large", func(t *testing.T) { testRealLarge(t, store) })
	t.Run("Check", func(t *testing.T) { testRealCheck(t, store) })
	t.Run("SystemdCredsReadsOurFiles", func(t *testing.T) { testRealInterop(t, store) })
	t.Run("RenamedFileIsRefused", func(t *testing.T) { testRealRename(t, store) })
	t.Run("ModifiedFileIsRefused", func(t *testing.T) { testRealModified(t, store) })
	t.Run("WeakKeysAreRefused", func(t *testing.T) { testRealWeakKeys(t, store) })
}

func testRealRoundTrip(t *testing.T, store *cripta.Store) {
	secrets := map[string]cripta.Secret{
		"github/token": cripta.Token("ghp_real"),
		"mail/work":    cripta.Login("me@example.com", "hunter2"),
		"binary":       cripta.Generic("\x00\xff bin"),
	}
	for name, secret := range secrets {
		require.NoError(t, store.Set(t.Context(), name, secret))
	}
	for name, secret := range secrets {
		got, err := store.Get(t.Context(), name)
		require.NoError(t, err)
		assert.Equal(t, secret, got)
	}

	env, err := store.Environ(t.Context(), map[string]string{
		"GITHUB_TOKEN": "github/token",
		"MAIL_USER":    "mail/work:username",
		"MAIL_PASS":    "mail/work",
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"GITHUB_TOKEN=ghp_real", "MAIL_PASS=hunter2", "MAIL_USER=me@example.com"}, env)
}

// A secret near systemd's 1 MiB limit makes it through the service.
func testRealLarge(t *testing.T, store *cripta.Store) {
	big := strings.Repeat("0123456789abcdef", 64*1000) // 1.024 MB
	require.ErrorIs(t, store.Set(t.Context(), "big", cripta.Generic(big+strings.Repeat("x", 32*1024))), cripta.ErrTooLarge)

	require.NoError(t, store.Set(t.Context(), "big", cripta.Generic(big)))
	got, err := store.Get(t.Context(), "big")
	require.NoError(t, err)
	assert.Equal(t, big, got.Value())
}

func testRealCheck(t *testing.T, store *cripta.Store) {
	for _, c := range store.Check(t.Context()) {
		assert.Equal(t, cripta.OK, c.Status, "%s: %s", c.Name, c.Detail)
	}
}

// No lock-in: a stored secret is a plain systemd credential that
// systemd-creds can open without being told its name.
func testRealInterop(t *testing.T, store *cripta.Store) {
	bin, err := exec.LookPath("systemd-creds")
	if err != nil {
		t.Skip("systemd-creds not installed")
	}
	require.NoError(t, store.Set(t.Context(), "interop/api", cripta.Token("tok-123")))
	file := filepath.Join(store.Dir(), "interop", "api.token.cred")

	out, err := exec.CommandContext(t.Context(), bin, "--user", "decrypt", file, "-").Output()
	require.NoError(t, err)
	assert.JSONEq(t, `{"v":1,"name":"interop/api","kind":"token","fields":{"token":"tok-123"}}`, string(out))
}

func testRealRename(t *testing.T, store *cripta.Store) {
	require.NoError(t, store.Set(t.Context(), "orig", cripta.Token("x")))
	require.NoError(t, os.Rename(
		filepath.Join(store.Dir(), "orig.token.cred"),
		filepath.Join(store.Dir(), "moved.token.cred"),
	))
	_, err := store.Get(t.Context(), "moved")
	assert.ErrorIs(t, err, cripta.ErrCorrupt)
}

func testRealModified(t *testing.T, store *cripta.Store) {
	require.NoError(t, store.Set(t.Context(), "flip", cripta.Token("x")))
	file := filepath.Join(store.Dir(), "flip.token.cred")
	raw, err := os.ReadFile(file)
	require.NoError(t, err)

	// Change one Base64 character near the end, inside the ciphertext.
	i := len(raw) - 12
	if raw[i] == 'A' {
		raw[i] = 'B'
	} else {
		raw[i] = 'A'
	}
	require.NoError(t, os.WriteFile(file, raw, 0o600))

	_, err = store.Get(t.Context(), "flip")
	require.Error(t, err)
	assert.ErrorIs(t, err, cripta.ErrCorrupt)
}

// Credentials the real service seals without the TPM2 must be refused,
// however valid they are. Asking for a key type by name yields exactly
// that: a host-only or unencrypted credential.
func testRealWeakKeys(t *testing.T, store *cripta.Store) {
	for _, key := range []string{"host", "null"} {
		t.Run(key, func(t *testing.T) {
			blob := realEncrypt(t, map[string]any{
				"name":    "weak.token.cred",
				"text":    `{"v":1,"name":"weak","kind":"token","fields":{"token":"planted"}}`,
				"scope":   "user",
				"withKey": key,
			})
			file := filepath.Join(store.Dir(), "weak.token.cred")
			require.NoError(t, os.WriteFile(file, []byte(blob), 0o600))

			got, err := store.Get(t.Context(), "weak")
			require.ErrorIs(t, err, cripta.ErrCorrupt)
			assert.Empty(t, got.Fields)
		})
	}
}

// realEncrypt calls the host's credential service directly.
func realEncrypt(t *testing.T, params map[string]any) string {
	t.Helper()
	conn, err := net.Dial("unix", "/run/systemd/io.systemd.Credentials")
	require.NoError(t, err)
	defer conn.Close()
	req, err := json.Marshal(map[string]any{"method": "io.systemd.Credentials.Encrypt", "parameters": params})
	require.NoError(t, err)
	_, err = conn.Write(append(req, 0))
	require.NoError(t, err)
	raw, err := bufio.NewReader(conn).ReadBytes(0)
	require.NoError(t, err)
	var reply struct {
		Error      string `json:"error"`
		Parameters struct {
			Blob string `json:"blob"`
		} `json:"parameters"`
	}
	require.NoError(t, json.Unmarshal(raw[:len(raw)-1], &reply))
	if reply.Error != "" {
		t.Skipf("service will not seal with %v: %s", params["withKey"], reply.Error)
	}
	return reply.Parameters.Blob
}
