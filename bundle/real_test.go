package bundle_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/bundle"
)

// TestReal moves secrets between two stores through the host's credential
// service and TPM2. It skips where there is none, unless
// CRIPTA_TEST_REAL=1 says there must be one.
func TestReal(t *testing.T) {
	src, err := cripta.Open(cripta.WithDir(filepath.Join(t.TempDir(), "src")))
	require.NoError(t, err)
	err = src.Set(t.Context(), "github", cripta.Token("ghp_real"))
	if errors.Is(err, cripta.ErrUnavailable) || errors.Is(err, cripta.ErrNoTPM2) {
		if os.Getenv("CRIPTA_TEST_REAL") == "1" {
			t.Fatalf("CRIPTA_TEST_REAL=1 but this host cannot seal: %v", err)
		}
		t.Skipf("no usable systemd credential service with TPM2 here: %v", err)
	}
	require.NoError(t, err)
	require.NoError(t, src.Set(t.Context(), "mail/work", cripta.Login("me@example.com", "hunter2")))
	require.NoError(t, src.Set(t.Context(), "blob", cripta.Generic("\x00\xff bin")))

	recipient, identity := newKey(t)
	var buf bytes.Buffer
	n, err := bundle.Export(t.Context(), src, &buf, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})
	require.NoError(t, err)
	assert.Equal(t, 3, n)

	dst, err := cripta.Open(cripta.WithDir(filepath.Join(t.TempDir(), "dst")))
	require.NoError(t, err)
	changes, err := bundle.Import(t.Context(), dst, &buf, bundle.ImportOptions{Identities: []age.Identity{identity}})
	require.NoError(t, err)
	assert.Len(t, changes, 3)

	for _, name := range []string{"github", "mail/work", "blob"} {
		want, err := src.Get(t.Context(), name)
		require.NoError(t, err)
		got, err := dst.Get(t.Context(), name)
		require.NoError(t, err)
		assert.Equal(t, want, got, name)
	}

	// The imported files are sealed credentials in their own right, not
	// copies: same secret, different ciphertext.
	a, err := os.ReadFile(filepath.Join(src.Dir(), "github.token.cred"))
	require.NoError(t, err)
	b, err := os.ReadFile(filepath.Join(dst.Dir(), "github.token.cred"))
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
}
