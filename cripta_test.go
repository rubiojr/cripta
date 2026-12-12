package cripta_test

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/internal/creds"
	"code.rbel.co/rubiojr/cripta/internal/credstest"
)

// newStore returns a store in a fresh directory, sealed by a fake
// credential service.
func newStore(t *testing.T) (*cripta.Store, *credstest.Server) {
	t.Helper()
	srv := credstest.Start(t)
	store, err := cripta.Open(
		cripta.WithDir(filepath.Join(t.TempDir(), "store")),
		cripta.WithSocket(srv.Socket),
	)
	require.NoError(t, err)
	return store, srv
}

func TestSetGet(t *testing.T) {
	tests := []struct {
		name   string
		secret cripta.Secret
		value  string
	}{
		{"github/token", cripta.Token("ghp_abc"), "ghp_abc"},
		{"mail/me@example.com", cripta.Login("me", "hunter2").With(cripta.FieldURL, "https://x.test/?a=1&b=<2>"), "hunter2"},
		{"ssh/laptop", cripta.SSHKey("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n", "ssh-ed25519 AAAA me"), "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"},
		{"wifi/home", cripta.WiFi("My Net", "pässwörd"), "pässwörd"},
		{"other", cripta.Generic("anything"), "anything"},
		{"binary", cripta.Generic("\x00\xff\xfe binary \n"), "\x00\xff\xfe binary \n"},
		{"app/custom", cripta.Secret{Kind: "oauth", Fields: map[string]string{"value": "v", "refresh": "r"}}, "v"},
	}
	store, _ := newStore(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, store.Set(t.Context(), tt.name, tt.secret))
			got, err := store.Get(t.Context(), tt.name)
			require.NoError(t, err)
			assert.Equal(t, tt.secret, got)
			assert.Equal(t, tt.value, got.Value())
		})
	}
}

func TestConstructors(t *testing.T) {
	login := cripta.Login("me", "pw")
	assert.Equal(t, cripta.KindLogin, login.Kind)
	assert.Equal(t, "me", login.Field(cripta.FieldUsername))
	assert.Equal(t, "", login.Field("nope"))

	assert.NotContains(t, cripta.SSHKey("priv", "").Fields, cripta.FieldPublicKey)
	assert.Equal(t, "MyNet", cripta.WiFi("MyNet", "k").Field(cripta.FieldSSID))

	with := login.With(cripta.FieldURL, "u")
	assert.NotContains(t, login.Fields, cripta.FieldURL, "With must not modify its receiver")
	assert.Equal(t, "u", with.Field(cripta.FieldURL))
}

func TestSecretJSON(t *testing.T) {
	secrets := []cripta.Secret{
		cripta.Token("ghp_abc"),
		cripta.Login("me", "p<&>w").With(cripta.FieldURL, "https://x.test"),
		cripta.Generic("\x00\xff binary"),
		cripta.SSHKey("priv\n", "pub").With("blob", "\xfe"),
	}
	for _, secret := range secrets {
		data, err := json.Marshal(secret)
		require.NoError(t, err)
		var got cripta.Secret
		require.NoError(t, json.Unmarshal(data, &got))
		assert.Equal(t, secret, got)
	}

	data, err := json.Marshal(cripta.Login("me", "pw"))
	require.NoError(t, err)
	assert.JSONEq(t, `{"kind":"login","fields":{"username":"me","password":"pw"}}`, string(data))
	data, err = json.Marshal(cripta.Generic("\xff"))
	require.NoError(t, err)
	assert.JSONEq(t, `{"kind":"secret","binary":{"value":"/w=="}}`, string(data))

	var s cripta.Secret
	err = json.Unmarshal([]byte(`{"kind":"token","fields":{"token":"a"},"binary":{"token":"/w=="}}`), &s)
	assert.ErrorIs(t, err, cripta.ErrInvalid, "one field cannot be given twice")
	assert.Error(t, json.Unmarshal([]byte(`{"kind":7}`), &s))

	// Decoding does not validate; Validate does.
	require.NoError(t, json.Unmarshal([]byte(`{"kind":"Bad Kind","fields":{"x":"y"}}`), &s))
	assert.ErrorIs(t, s.Validate(), cripta.ErrInvalid)
	assert.NoError(t, cripta.Token("x").Validate())
}

func TestSecretNeverPrintsValues(t *testing.T) {
	s := cripta.Login("me@example.com", "hunter2")
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("got", "secret", s)

	for _, out := range []string{
		fmt.Sprint(s), fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s),
		fmt.Sprintf("%q", s), fmt.Sprintf("%v", &s), fmt.Sprintf("%v", []cripta.Secret{s}),
		log.String(),
	} {
		assert.NotContains(t, out, "hunter2")
		assert.NotContains(t, out, "me@example.com")
		assert.Contains(t, out, "login")
	}
	assert.Equal(t, "cripta.Secret{login: password, username}", s.String())
}

func TestInvalidNames(t *testing.T) {
	store, srv := newStore(t)
	bad := []string{
		"", "/", "a/", "/a", "a//b", ".", "..", "../x", "a/../b", ".hidden", "a/.b",
		"has space", "tab\t", "new\nline", "nul\x00", "a:b", "a\\b", "ñ", "a*", "-dash",
		"x.cred", "a.cred/b", strings.Repeat("a", 129), strings.Repeat("a/", 128),
	}
	for _, name := range bad {
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			assert.False(t, cripta.ValidName(name))
			assert.ErrorIs(t, store.Set(t.Context(), name, cripta.Token("x")), cripta.ErrInvalid)
			_, err := store.Get(t.Context(), name)
			assert.ErrorIs(t, err, cripta.ErrInvalid)
			_, err = store.Stat(name)
			assert.ErrorIs(t, err, cripta.ErrInvalid)
			assert.ErrorIs(t, store.Delete(name), cripta.ErrInvalid)
		})
	}
	assert.Zero(t, srv.Calls("Encrypt"))
	assert.NoDirExists(t, store.Dir(), "rejected names must not create the store")

	for _, name := range []string{"a", "A/b_c/d-e", "mail/me+tag@example.com", "v1.2", "_x", strings.Repeat("a", 128)} {
		assert.True(t, cripta.ValidName(name), name)
	}
}

func TestInvalidSecrets(t *testing.T) {
	store, _ := newStore(t)
	bad := map[string]cripta.Secret{
		"no kind":        {Fields: map[string]string{"value": "x"}},
		"upper kind":     {Kind: "Token", Fields: map[string]string{"value": "x"}},
		"dotted kind":    {Kind: "a.b", Fields: map[string]string{"value": "x"}},
		"path kind":      {Kind: "../x", Fields: map[string]string{"value": "x"}},
		"no fields":      {Kind: cripta.KindToken},
		"bad field name": {Kind: cripta.KindToken, Fields: map[string]string{"Bad Field": "x"}},
		"empty field":    {Kind: cripta.KindToken, Fields: map[string]string{"": "x"}},
	}
	for name, secret := range bad {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, store.Set(t.Context(), "x", secret), cripta.ErrInvalid)
		})
	}
}

func TestNotFound(t *testing.T) {
	store, _ := newStore(t)

	// Before the store directory exists.
	_, err := store.Get(t.Context(), "nope")
	assert.ErrorIs(t, err, cripta.ErrNotFound)
	_, err = store.Stat("nope")
	assert.ErrorIs(t, err, cripta.ErrNotFound)
	assert.ErrorIs(t, store.Delete("nope"), cripta.ErrNotFound)
	entries, err := store.List()
	require.NoError(t, err)
	assert.Empty(t, entries)
	assert.NoDirExists(t, store.Dir(), "reading must not create the store")

	// And after.
	require.NoError(t, store.Set(t.Context(), "a/b", cripta.Token("x")))
	for _, name := range []string{"nope", "a", "a/b/c", "a/nope", "x/y/z"} {
		_, err = store.Get(t.Context(), name)
		assert.ErrorIs(t, err, cripta.ErrNotFound, name)
		assert.ErrorIs(t, store.Delete(name), cripta.ErrNotFound, name)
	}
}

func TestListAndStat(t *testing.T) {
	store, srv := newStore(t)
	require.NoError(t, store.Set(t.Context(), "zeta", cripta.Token("1")))
	require.NoError(t, store.Set(t.Context(), "mail/work", cripta.Login("u", "p")))
	require.NoError(t, store.Set(t.Context(), "a.b", cripta.WiFi("s", "k")))
	require.NoError(t, store.Set(t.Context(), "mail/deep/er", cripta.Generic("x")))

	// Things that are not secrets and must be ignored.
	require.NoError(t, os.WriteFile(filepath.Join(store.Dir(), "README"), []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(store.Dir(), ".tmp-1-2"), []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(store.Dir(), "nokind.cred"), []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(store.Dir(), "bad name.token.cred"), []byte("x"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(store.Dir(), "dir.token.cred"), 0o700))

	decrypts := srv.Calls("Decrypt")
	entries, err := store.List()
	require.NoError(t, err)
	assert.Equal(t, decrypts, srv.Calls("Decrypt"), "List must not decrypt")

	var names []string
	for _, e := range entries {
		names = append(names, e.Name+":"+string(e.Kind))
		assert.WithinDuration(t, time.Now(), e.Updated, time.Minute)
	}
	assert.Equal(t, []string{"a.b:wifi", "mail/deep/er:secret", "mail/work:login", "zeta:token"}, names)

	entry, err := store.Stat("mail/work")
	require.NoError(t, err)
	assert.Equal(t, "mail/work", entry.Name)
	assert.Equal(t, cripta.KindLogin, entry.Kind)
}

func TestReplace(t *testing.T) {
	store, _ := newStore(t)
	require.NoError(t, store.Set(t.Context(), "x", cripta.Token("old")))
	require.NoError(t, store.Set(t.Context(), "x", cripta.Token("new")))
	got, err := store.Get(t.Context(), "x")
	require.NoError(t, err)
	assert.Equal(t, "new", got.Value())

	// Changing the kind leaves one file, not two.
	require.NoError(t, store.Set(t.Context(), "x", cripta.Login("u", "p")))
	got, err = store.Get(t.Context(), "x")
	require.NoError(t, err)
	assert.Equal(t, cripta.KindLogin, got.Kind)
	assert.NoFileExists(t, filepath.Join(store.Dir(), "x.token.cred"))

	entries, err := store.List()
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, cripta.KindLogin, entries[0].Kind)
}

// If a kind change was interrupted and two files hold one name, the
// newest wins everywhere and Delete clears both.
func TestInterruptedKindChange(t *testing.T) {
	store, srv := newStore(t)
	require.NoError(t, store.Set(t.Context(), "x", cripta.Login("u", "p")))

	stale := filepath.Join(store.Dir(), "x.token.cred")
	plaintext := `{"v":1,"name":"x","kind":"token","fields":{"token":"stale"}}`
	blob := credstest.Blob(creds.HeaderHostTPM2ScopedPinnedSRK, "x.token.cred", []byte(plaintext))
	require.NoError(t, os.WriteFile(stale, []byte(blob), 0o600))
	old := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(stale, old, old))
	_ = srv

	got, err := store.Get(t.Context(), "x")
	require.NoError(t, err)
	assert.Equal(t, cripta.KindLogin, got.Kind)
	entries, err := store.List()
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, cripta.KindLogin, entries[0].Kind)

	require.NoError(t, store.Delete("x"))
	assert.NoFileExists(t, stale)
	_, err = store.Get(t.Context(), "x")
	assert.ErrorIs(t, err, cripta.ErrNotFound)
}

func TestDeletePrunesEmptyDirs(t *testing.T) {
	store, _ := newStore(t)
	require.NoError(t, store.Set(t.Context(), "a/b/c", cripta.Token("x")))
	require.NoError(t, store.Set(t.Context(), "a/keep", cripta.Token("x")))

	require.NoError(t, store.Delete("a/b/c"))
	assert.NoDirExists(t, filepath.Join(store.Dir(), "a", "b"))
	assert.DirExists(t, filepath.Join(store.Dir(), "a"), "a directory still in use stays")

	require.NoError(t, store.Delete("a/keep"))
	assert.NoDirExists(t, filepath.Join(store.Dir(), "a"))
	assert.DirExists(t, store.Dir())
}

func TestFilesArePrivateAndPlainCredentials(t *testing.T) {
	store, _ := newStore(t)
	require.NoError(t, store.Set(t.Context(), "team/api", cripta.Token("x")))

	for path, mode := range map[string]os.FileMode{
		store.Dir():                        0o700,
		filepath.Join(store.Dir(), "team"): 0o700,
		filepath.Join(store.Dir(), "team", "api.token.cred"): 0o600,
	} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, mode, info.Mode().Perm(), path)
	}

	raw, err := os.ReadFile(filepath.Join(store.Dir(), "team", "api.token.cred"))
	require.NoError(t, err)
	assert.NoError(t, creds.CheckSealed(strings.TrimSpace(string(raw))))

	left, err := filepath.Glob(filepath.Join(store.Dir(), "team", ".tmp-*"))
	require.NoError(t, err)
	assert.Empty(t, left, "temporary files must not be left behind")
}

// The credential name sealed by systemd is the file's base name, which is
// what lets `systemd-creds --user decrypt <file> -` work by hand.
func TestCredentialNameIsFileName(t *testing.T) {
	store, srv := newStore(t)
	require.NoError(t, store.Set(t.Context(), "team/api", cripta.Token("x")))
	assert.Equal(t, "api.token.cred", srv.LastParams()["name"])
}

func TestTampering(t *testing.T) {
	seal := func(name string, plaintext string) string {
		return credstest.Blob(creds.HeaderHostTPM2ScopedPinnedSRK, name, []byte(plaintext))
	}
	tests := []struct {
		name    string
		content string
		want    error
		text    string
	}{
		{"host key only", credstest.Blob(creds.HeaderHostScoped, "x.token.cred", []byte(`{}`)), cripta.ErrNoTPM2, "host key only"},
		{"null key", credstest.Blob(creds.HeaderNull, "x.token.cred", []byte(`{}`)), cripta.ErrCorrupt, "not encrypted"},
		{"garbage", "this is not a credential at all, not even close", cripta.ErrCorrupt, ""},
		{"empty", "", cripta.ErrCorrupt, ""},
		{"renamed file", seal("y.token.cred", `{"v":1,"name":"y","kind":"token","fields":{"token":"t"}}`), cripta.ErrCorrupt, "different name"},
		{"moved from another directory", seal("x.token.cred", `{"v":1,"name":"other/x","kind":"token","fields":{"token":"t"}}`), cripta.ErrCorrupt, `holds token "other/x"`},
		{"kind swapped", seal("x.token.cred", `{"v":1,"name":"x","kind":"login","fields":{"password":"t"}}`), cripta.ErrCorrupt, "holds login"},
		{"not an envelope", seal("x.token.cred", `plain text`), cripta.ErrCorrupt, "not a cripta secret"},
		{"future version", seal("x.token.cred", `{"v":2,"name":"x","kind":"token"}`), cripta.ErrCorrupt, "version 2"},
		{"oversized", strings.Repeat("A", 3*1024*1024), cripta.ErrCorrupt, "too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, _ := newStore(t)
			require.NoError(t, os.MkdirAll(store.Dir(), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(store.Dir(), "x.token.cred"), []byte(tt.content), 0o600))

			got, err := store.Get(t.Context(), "x")
			require.ErrorIs(t, err, tt.want)
			assert.ErrorContains(t, err, tt.text)
			assert.Empty(t, got.Fields)
		})
	}
}

// A credential wrapped the way systemd-creds writes it still loads.
func TestReadsWrappedBase64(t *testing.T) {
	store, _ := newStore(t)
	require.NoError(t, store.Set(t.Context(), "x", cripta.Token("tok")))
	file := filepath.Join(store.Dir(), "x.token.cred")
	raw, err := os.ReadFile(file)
	require.NoError(t, err)

	var wrapped strings.Builder
	for i, c := range strings.TrimSpace(string(raw)) {
		if i > 0 && i%79 == 0 {
			wrapped.WriteString("\n")
		}
		wrapped.WriteRune(c)
	}
	require.NoError(t, os.WriteFile(file, []byte(wrapped.String()+"\n"), 0o600))

	got, err := store.Get(t.Context(), "x")
	require.NoError(t, err)
	assert.Equal(t, "tok", got.Value())
}

// Symlinks planted in the store must not lead reads or writes outside it.
func TestSymlinksCannotEscapeTheStore(t *testing.T) {
	store, _ := newStore(t)
	require.NoError(t, store.Set(t.Context(), "inside", cripta.Token("x")))

	outside := t.TempDir()
	blob := credstest.Blob(creds.HeaderHostTPM2ScopedPinnedSRK, "x.token.cred",
		[]byte(`{"v":1,"name":"evil/x","kind":"token","fields":{"token":"planted"}}`))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "x.token.cred"), []byte(blob), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(store.Dir(), "evil")))

	_, err := store.Get(t.Context(), "evil/x")
	require.Error(t, err)
	assert.NotErrorIs(t, err, cripta.ErrCorrupt, "the file outside must not even be read")

	require.Error(t, store.Set(t.Context(), "evil/new", cripta.Token("x")))
	assert.NoFileExists(t, filepath.Join(outside, "new.token.cred"))

	require.Error(t, store.Delete("evil/x"))
	assert.FileExists(t, filepath.Join(outside, "x.token.cred"))

	// A symlinked file is not a secret either.
	require.NoError(t, os.Symlink(filepath.Join(outside, "x.token.cred"), filepath.Join(store.Dir(), "link.token.cred")))
	entries, err := store.List()
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotEqual(t, "link", e.Name)
	}
}

func TestSetFailureLeavesNothingBehind(t *testing.T) {
	store, srv := newStore(t)
	require.NoError(t, store.Set(t.Context(), "x", cripta.Token("old")))

	srv.SealWith(creds.HeaderHostScoped) // the TPM went away
	err := store.Set(t.Context(), "x", cripta.Token("new"))
	require.ErrorIs(t, err, cripta.ErrNoTPM2)
	err = store.Set(t.Context(), "y", cripta.Token("new"))
	require.ErrorIs(t, err, cripta.ErrNoTPM2)

	srv.SealWith(creds.HeaderHostTPM2ScopedPinnedSRK)
	got, err := store.Get(t.Context(), "x")
	require.NoError(t, err)
	assert.Equal(t, "old", got.Value(), "a failed Set must keep the previous secret")
	entries, err := store.List()
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

func TestTooLarge(t *testing.T) {
	store, _ := newStore(t)
	err := store.Set(t.Context(), "big", cripta.Generic(strings.Repeat("x", 1024*1024)))
	assert.ErrorIs(t, err, cripta.ErrTooLarge)
	assert.NoError(t, store.Set(t.Context(), "fits", cripta.Generic(strings.Repeat("x", 1000*1000))))
}

func TestUnavailableService(t *testing.T) {
	store, err := cripta.Open(
		cripta.WithDir(t.TempDir()),
		cripta.WithSocket(filepath.Join(t.TempDir(), "nope.sock")),
	)
	require.NoError(t, err)
	assert.ErrorIs(t, store.Set(t.Context(), "x", cripta.Token("x")), cripta.ErrUnavailable)
	entries, err := store.List()
	require.NoError(t, err, "listing works without the service")
	assert.Empty(t, entries)
}

func TestConcurrentUse(t *testing.T) {
	store, _ := newStore(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			name := fmt.Sprintf("n/%d", i%4)
			for range 10 {
				if err := store.Set(t.Context(), name, cripta.Token("v")); err != nil {
					t.Error(err)
					return
				}
				if got, err := store.Get(t.Context(), name); err != nil || got.Value() != "v" {
					t.Errorf("get %s: %q %v", name, got.Value(), err)
					return
				}
				if _, err := store.List(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	entries, err := store.List()
	require.NoError(t, err)
	assert.Len(t, entries, 4)
}

// Writers storing one name as different kinds must not delete each
// other's file: whatever the interleaving, exactly one secret is left.
func TestConcurrentKindChange(t *testing.T) {
	store, _ := newStore(t)
	for round := range 50 {
		var wg sync.WaitGroup
		for _, secret := range []cripta.Secret{
			cripta.Token("t"), cripta.Login("u", "p"), cripta.WiFi("s", "k"), cripta.Generic("g"),
		} {
			wg.Go(func() {
				if err := store.Set(t.Context(), "contested", secret); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()

		files, err := filepath.Glob(filepath.Join(store.Dir(), "contested.*.cred"))
		require.NoError(t, err)
		require.Len(t, files, 1, "round %d", round)
		_, err = store.Get(t.Context(), "contested")
		require.NoError(t, err, "round %d", round)
	}
}

// A reader must not trip over a writer changing the secret's kind.
func TestGetDuringKindChange(t *testing.T) {
	store, _ := newStore(t)
	require.NoError(t, store.Set(t.Context(), "x", cripta.Token("v")))

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		defer close(done)
		for i := range 200 {
			secret := cripta.Token("v")
			if i%2 == 0 {
				secret = cripta.Generic("v")
			}
			if err := store.Set(t.Context(), "x", secret); err != nil {
				t.Error(err)
				return
			}
		}
	})
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			got, err := store.Get(t.Context(), "x")
			if err != nil || got.Value() != "v" {
				t.Errorf("get during kind change: %q %v", got.Value(), err)
				return
			}
		}
	})
	wg.Wait()
}

// A delete pruning directories must not break a write into them.
func TestConcurrentSetAndDelete(t *testing.T) {
	store, _ := newStore(t)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			name := fmt.Sprintf("deep/dir/%d", i)
			for range 50 {
				if err := store.Set(t.Context(), name, cripta.Token("v")); err != nil {
					t.Errorf("set %s: %v", name, err)
					return
				}
				if err := store.Delete(name); err != nil {
					t.Errorf("delete %s: %v", name, err)
					return
				}
			}
		})
	}
	wg.Wait()
	entries, err := store.List()
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestDefaultDir(t *testing.T) {
	t.Setenv("CRIPTA_DIR", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("HOME", "/home/someone")
	store, err := cripta.Open()
	require.NoError(t, err)
	assert.Equal(t, "/home/someone/.local/share/cripta", store.Dir())

	t.Setenv("XDG_DATA_HOME", "/data")
	store, err = cripta.Open()
	require.NoError(t, err)
	assert.Equal(t, "/data/cripta", store.Dir())

	t.Setenv("XDG_DATA_HOME", "relative/ignored")
	store, err = cripta.Open()
	require.NoError(t, err)
	assert.Equal(t, "/home/someone/.local/share/cripta", store.Dir())

	t.Setenv("CRIPTA_DIR", "/elsewhere")
	store, err = cripta.Open()
	require.NoError(t, err)
	assert.Equal(t, "/elsewhere", store.Dir())

	store, err = cripta.Open(cripta.WithDir("/explicit"))
	require.NoError(t, err)
	assert.Equal(t, "/explicit", store.Dir())
}

func TestCheck(t *testing.T) {
	status := func(checks []cripta.Check) map[string]cripta.Status {
		out := map[string]cripta.Status{}
		for _, c := range checks {
			out[c.Name] = c.Status
			if c.Status != cripta.OK {
				assert.NotEmpty(t, c.Hint+c.Detail, c.Name)
			}
		}
		return out
	}

	t.Run("healthy", func(t *testing.T) {
		store, _ := newStore(t)
		checks := store.Check(t.Context())
		assert.Equal(t, map[string]cripta.Status{"service": cripta.OK, "seal": cripta.OK, "store": cripta.OK}, status(checks))
		assert.NoDirExists(t, store.Dir(), "Check must not create the store")

		require.NoError(t, store.Set(t.Context(), "x", cripta.Token("x")))
		checks = store.Check(t.Context())
		assert.Equal(t, cripta.OK, status(checks)["store"])
		assert.Contains(t, checks[2].Detail, "1 secrets")
	})

	t.Run("no TPM2", func(t *testing.T) {
		store, srv := newStore(t)
		srv.SealWith(creds.HeaderHostScoped)
		checks := store.Check(t.Context())
		assert.Equal(t, cripta.Fail, status(checks)["seal"])
		assert.Contains(t, checks[1].Hint, "TPM")
	})

	t.Run("no service", func(t *testing.T) {
		store, err := cripta.Open(cripta.WithDir(t.TempDir()), cripta.WithSocket(filepath.Join(t.TempDir(), "nope")))
		require.NoError(t, err)
		got := status(store.Check(t.Context()))
		assert.Equal(t, cripta.Fail, got["service"])
		assert.Equal(t, cripta.Fail, got["seal"])
	})

	t.Run("open store directory", func(t *testing.T) {
		store, _ := newStore(t)
		require.NoError(t, os.MkdirAll(store.Dir(), 0o755))
		require.NoError(t, os.Chmod(store.Dir(), 0o755))
		checks := store.Check(t.Context())
		assert.Equal(t, cripta.Warn, status(checks)["store"])
		assert.Contains(t, checks[2].Hint, "chmod 700")
	})

	t.Run("store is a file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		srv := credstest.Start(t)
		store, err := cripta.Open(cripta.WithDir(file), cripta.WithSocket(srv.Socket))
		require.NoError(t, err)
		assert.Equal(t, cripta.Fail, status(store.Check(t.Context()))["store"])
	})

	assert.Equal(t, "ok", cripta.OK.String())
	assert.Equal(t, "warn", cripta.Warn.String())
	assert.Equal(t, "fail", cripta.Fail.String())
}
