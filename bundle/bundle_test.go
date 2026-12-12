package bundle_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/bundle"
	"code.rbel.co/rubiojr/cripta/internal/creds"
	"code.rbel.co/rubiojr/cripta/internal/credstest"
)

func TestMain(m *testing.M) {
	bundle.FastPassphrases()
	os.Exit(m.Run())
}

// newStore returns an empty store sealed by its own fake service: two of
// them stand in for two machines.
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

var fixtures = map[string]cripta.Secret{
	"github":      cripta.Token("ghp_abc"),
	"mail/work":   cripta.Login("me@example.com", "hunter2").With(cripta.FieldURL, "https://mail.test/?a=<1>&b"),
	"mail/home":   cripta.Login("me", "pw"),
	"ssh/laptop":  cripta.SSHKey("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n", "ssh-ed25519 AAAA me"),
	"wifi/home":   cripta.WiFi("My Net", "wpa key"),
	"blob":        cripta.Generic("\x00\xff\xfe binary"),
	"app/session": {Kind: "oauth", Fields: map[string]string{"value": "v", "refresh": "r"}},
}

// sourceStore returns a store holding the fixtures.
func sourceStore(t *testing.T) *cripta.Store {
	t.Helper()
	store, _ := newStore(t)
	for name, secret := range fixtures {
		require.NoError(t, store.Set(t.Context(), name, secret))
	}
	return store
}

func stored() int { return len(fixtures) }

// newKey returns a post-quantum age key pair, what age-keygen makes.
func newKey(t *testing.T) (age.Recipient, age.Identity) {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	return id.Recipient(), id
}

// classicKey returns an X25519 age key pair, as older age versions made.
func classicKey(t *testing.T) *age.X25519Identity {
	t.Helper()
	//lint:ignore SA1019 classic keys are still accepted, and tested here
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	return id
}

// export packs the whole source store for recipient.
func export(t *testing.T, store *cripta.Store, opts bundle.ExportOptions) []byte {
	t.Helper()
	var buf bytes.Buffer
	_, err := bundle.Export(t.Context(), store, &buf, opts)
	require.NoError(t, err)
	return buf.Bytes()
}

func assertHolds(t *testing.T, store *cripta.Store, names ...string) {
	t.Helper()
	for _, name := range names {
		got, err := store.Get(t.Context(), name)
		require.NoError(t, err, name)
		assert.Equal(t, fixtures[name], got, name)
	}
}

func TestRoundTrip(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)

	var buf bytes.Buffer
	n, err := bundle.Export(t.Context(), src, &buf, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})
	require.NoError(t, err)
	assert.Equal(t, stored(), n)

	dst, dstService := newStore(t)
	changes, err := bundle.Import(t.Context(), dst, &buf, bundle.ImportOptions{Identities: []age.Identity{identity}})
	require.NoError(t, err)
	require.Len(t, changes, stored())

	var names []string
	for _, c := range changes {
		assert.Equal(t, bundle.Imported, c.Action)
		assert.Equal(t, fixtures[c.Name].Kind, c.Kind)
		names = append(names, c.Name)
	}
	assert.IsIncreasing(t, names, "changes come in name order")
	assertHolds(t, dst, names...)
	assert.Equal(t, stored(), dstService.Calls("Encrypt"), "every secret is sealed again on the new machine")
}

func TestBundleIsEncrypted(t *testing.T) {
	src := sourceStore(t)
	recipient, _ := newKey(t)

	for _, armored := range []bool{false, true} {
		data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Armor: armored})
		for _, leak := range []string{"ghp_abc", "hunter2", "me@example.com", "mail/work", "github", "wpa key", "cripta"} {
			assert.NotContains(t, string(data), leak)
		}
		if armored {
			assert.True(t, strings.HasPrefix(string(data), armor.Header))
			assert.True(t, strings.HasSuffix(strings.TrimSpace(string(data)), armor.Footer))
		} else {
			assert.True(t, strings.HasPrefix(string(data), "age-encryption.org/v1\n"))
		}
	}
}

// A bundle is a plain age file: anything that speaks age can open it.
func TestBundleIsPlainAge(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Prefix: "github"})

	r, err := age.Decrypt(bytes.NewReader(data), identity)
	require.NoError(t, err)
	plaintext, err := io.ReadAll(r)
	require.NoError(t, err)

	var got struct {
		Format  string
		Version int
		Created string
		Secrets []struct {
			Name   string
			Secret struct {
				Kind   string
				Fields map[string]string
			}
		}
	}
	require.NoError(t, json.Unmarshal(plaintext, &got))
	assert.Equal(t, "cripta-bundle", got.Format)
	assert.Equal(t, 1, got.Version)
	assert.Regexp(t, `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`, got.Created)
	require.Len(t, got.Secrets, 1)
	assert.Equal(t, "github", got.Secrets[0].Name)
	assert.Equal(t, "token", got.Secrets[0].Secret.Kind)
	assert.Equal(t, "ghp_abc", got.Secrets[0].Secret.Fields["token"])
}

func TestArmoredRoundTrip(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Armor: true})

	dst, _ := newStore(t)
	changes, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{identity}})
	require.NoError(t, err)
	assert.Len(t, changes, stored())
	assertHolds(t, dst, "blob", "mail/work")
}

func TestExportPrefix(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)

	var buf bytes.Buffer
	n, err := bundle.Export(t.Context(), src, &buf, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Prefix: "mail/"})
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	dst, _ := newStore(t)
	_, err = bundle.Import(t.Context(), dst, &buf, bundle.ImportOptions{Identities: []age.Identity{identity}})
	require.NoError(t, err)
	entries, err := dst.List()
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.Equal(t, "mail/home", entries[0].Name)
	assert.Equal(t, "mail/work", entries[1].Name)
}

func TestExportErrors(t *testing.T) {
	src := sourceStore(t)
	recipient, _ := newKey(t)
	var buf bytes.Buffer

	_, err := bundle.Export(t.Context(), src, &buf, bundle.ExportOptions{})
	require.ErrorIs(t, err, cripta.ErrInvalid, "an export nobody can open is refused")
	assert.Zero(t, buf.Len())

	_, err = bundle.Export(t.Context(), src, &buf, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Prefix: "nope/"})
	require.ErrorIs(t, err, cripta.ErrNotFound)
	assert.Zero(t, buf.Len())

	empty, _ := newStore(t)
	_, err = bundle.Export(t.Context(), empty, &buf, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})
	require.ErrorIs(t, err, cripta.ErrNotFound)
	assert.ErrorContains(t, err, "store is empty")

	// A passphrase cannot be mixed with keys: age refuses.
	pass, err := bundle.PassphraseRecipient("correct horse")
	require.NoError(t, err)
	_, err = bundle.Export(t.Context(), src, &buf, bundle.ExportOptions{Recipients: []age.Recipient{pass, recipient}})
	require.Error(t, err)
	assert.Zero(t, buf.Len())
}

// One secret that cannot be decrypted fails the export before a byte is
// written.
func TestExportIsAllOrNothing(t *testing.T) {
	src := sourceStore(t)
	recipient, _ := newKey(t)
	planted := credstest.Blob(creds.HeaderNull, "zz.token.cred", []byte("planted"))
	require.NoError(t, os.WriteFile(filepath.Join(src.Dir(), "zz.token.cred"), []byte(planted), 0o600))

	var buf bytes.Buffer
	_, err := bundle.Export(t.Context(), src, &buf, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})
	require.ErrorIs(t, err, cripta.ErrCorrupt)
	assert.Zero(t, buf.Len())
}

func TestImportKeepsExistingSecrets(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})
	opts := bundle.ImportOptions{Identities: []age.Identity{identity}}

	dst, _ := newStore(t)
	require.NoError(t, dst.Set(t.Context(), "github", cripta.Token("mine")))
	require.NoError(t, dst.Set(t.Context(), "mail/work", cripta.Generic("kept, though the kind differs")))

	changes, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), opts)
	require.NoError(t, err)
	actions := map[string]bundle.Action{}
	for _, c := range changes {
		actions[c.Name] = c.Action
	}
	assert.Equal(t, bundle.Skipped, actions["github"])
	assert.Equal(t, bundle.Skipped, actions["mail/work"])
	assert.Equal(t, bundle.Imported, actions["blob"])

	got, err := dst.Get(t.Context(), "github")
	require.NoError(t, err)
	assert.Equal(t, "mine", got.Value(), "an existing secret is left alone")
	got, err = dst.Get(t.Context(), "mail/work")
	require.NoError(t, err)
	assert.Equal(t, cripta.KindSecret, got.Kind)

	// With Overwrite the bundle wins.
	opts.Overwrite = true
	changes, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), opts)
	require.NoError(t, err)
	for _, c := range changes {
		assert.Equal(t, bundle.Replaced, c.Action, c.Name)
	}
	assertHolds(t, dst, "github", "mail/work")
}

func TestImportDryRun(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})

	dst, srv := newStore(t)
	require.NoError(t, dst.Set(t.Context(), "github", cripta.Token("mine")))
	seals := srv.Calls("Encrypt")

	for _, overwrite := range []bool{false, true} {
		changes, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{
			Identities: []age.Identity{identity}, DryRun: true, Overwrite: overwrite,
		})
		require.NoError(t, err)
		require.Len(t, changes, stored())
		for _, c := range changes {
			want := bundle.Imported
			if c.Name == "github" {
				want = bundle.Skipped
				if overwrite {
					want = bundle.Replaced
				}
			}
			assert.Equal(t, want, c.Action, c.Name)
		}
	}
	assert.Equal(t, seals, srv.Calls("Encrypt"), "a dry run seals nothing")
	entries, err := dst.List()
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

func TestWrongKey(t *testing.T) {
	src := sourceStore(t)
	recipient, _ := newKey(t)
	_, stranger := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})

	dst, srv := newStore(t)
	_, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{stranger}})
	require.ErrorIs(t, err, bundle.ErrKey)

	pass, err := bundle.PassphraseIdentity("a passphrase")
	require.NoError(t, err)
	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{pass}})
	require.Error(t, err, "a passphrase does not open a bundle made for a key")

	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{})
	require.ErrorIs(t, err, cripta.ErrInvalid)
	assert.Zero(t, srv.Calls("Encrypt"))
}

func TestPassphrase(t *testing.T) {
	src := sourceStore(t)
	recipient, err := bundle.PassphraseRecipient("correct horse battery staple")
	require.NoError(t, err)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Prefix: "mail/"})

	dst, _ := newStore(t)
	wrong, err := bundle.PassphraseIdentity("incorrect horse")
	require.NoError(t, err)
	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{wrong}})
	require.ErrorIs(t, err, bundle.ErrKey)

	right, err := bundle.PassphraseIdentity("correct horse battery staple")
	require.NoError(t, err)
	changes, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{right}})
	require.NoError(t, err)
	assert.Len(t, changes, 2)
	assertHolds(t, dst, "mail/work", "mail/home")

	_, err = bundle.PassphraseRecipient("")
	assert.ErrorIs(t, err, cripta.ErrInvalid)
	_, err = bundle.PassphraseIdentity("")
	assert.ErrorIs(t, err, cripta.ErrInvalid)
}

// Classic age keys still work, on their own.
func TestClassicKey(t *testing.T) {
	src := sourceStore(t)
	x := classicKey(t)
	recipient, err := bundle.ParseRecipient(x.Recipient().String())
	require.NoError(t, err)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Prefix: "github"})

	dst, _ := newStore(t)
	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{x}})
	require.NoError(t, err)
	assertHolds(t, dst, "github")

	// age will not weaken a post-quantum bundle with a classic recipient.
	pq, _ := newKey(t)
	var buf bytes.Buffer
	_, err = bundle.Export(t.Context(), src, &buf, bundle.ExportOptions{Recipients: []age.Recipient{pq, recipient}})
	require.Error(t, err)
	assert.Zero(t, buf.Len())
}

func TestSeveralRecipients(t *testing.T) {
	src := sourceStore(t)
	r1, id1 := newKey(t)
	r2, id2 := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{r1, r2}, Prefix: "github"})

	for _, id := range []age.Identity{id1, id2} {
		dst, _ := newStore(t)
		_, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{id}})
		require.NoError(t, err)
		assertHolds(t, dst, "github")
	}
}

// seal encrypts arbitrary plaintext as a bundle would be, to feed Import
// things Export never writes.
func seal(t *testing.T, recipient age.Recipient, plaintext string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipient)
	require.NoError(t, err)
	_, err = io.WriteString(w, plaintext)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

// With a public key anybody can make a bundle, so nothing in one is
// trusted: a single bad entry fails the import with the store untouched.
func TestHostileBundles(t *testing.T) {
	recipient, identity := newKey(t)
	good := `{"name":"ok","secret":{"kind":"token","fields":{"token":"t"}}}`
	wrap := func(secrets string) string {
		return `{"format":"cripta-bundle","version":1,"created":"2026-01-02T03:04:05Z","secrets":[` + secrets + `]}`
	}
	tests := []struct {
		name      string
		plaintext string
		text      string
	}{
		{"path traversal", wrap(good + `,{"name":"../../etc/cron.d/x","secret":{"kind":"token","fields":{"token":"t"}}}`), "unusable name"},
		{"absolute path", wrap(`{"name":"/etc/passwd","secret":{"kind":"token","fields":{"token":"t"}}}`), "unusable name"},
		{"hidden file", wrap(`{"name":".lock","secret":{"kind":"token","fields":{"token":"t"}}}`), "unusable name"},
		{"empty name", wrap(`{"name":"","secret":{"kind":"token","fields":{"token":"t"}}}`), "unusable name"},
		{"kind with a path", wrap(good + `,{"name":"x","secret":{"kind":"../../x","fields":{"token":"t"}}}`), "kind"},
		{"no fields", wrap(good + `,{"name":"x","secret":{"kind":"token"}}`), "no fields"},
		{"bad field name", wrap(`{"name":"x","secret":{"kind":"token","fields":{"Bad Name":"t"}}}`), "field name"},
		{"duplicate name", wrap(good + "," + good), "appears twice"},
		{"field given twice", wrap(`{"name":"x","secret":{"kind":"token","fields":{"token":"a"},"binary":{"token":"/w=="}}}`), "both text and binary"},
		{"not json", "just some text", ""},
		{"other format", `{"format":"something-else","version":1,"secrets":[` + good + `]}`, "not a cripta bundle"},
		{"future version", `{"format":"cripta-bundle","version":2,"secrets":[` + good + `]}`, "version 2"},
		{"no format", `{"secrets":[` + good + `]}`, "not a cripta bundle"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dst, srv := newStore(t)
			data := seal(t, recipient, tt.plaintext)
			changes, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{identity}})
			require.ErrorIs(t, err, bundle.ErrFormat)
			assert.ErrorContains(t, err, tt.text)
			assert.Empty(t, changes)
			assert.Zero(t, srv.Calls("Encrypt"), "nothing is stored from a bundle with a bad entry")
			assert.NoDirExists(t, dst.Dir())
		})
	}
}

// A bundle that expands past the limit is refused before it is parsed.
func TestOversizedBundle(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})
	opts := bundle.ImportOptions{Identities: []age.Identity{identity}}

	t.Cleanup(bundle.SetMaxSize(64))
	dst, srv := newStore(t)
	_, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), opts)
	require.ErrorIs(t, err, bundle.ErrFormat)
	assert.ErrorContains(t, err, "larger than")
	assert.Zero(t, srv.Calls("Encrypt"))

	// Exactly at the limit is fine.
	small := seal(t, recipient, `{"format":"cripta-bundle","version":1,"secrets":[]}`)
	bundle.SetMaxSize(len(`{"format":"cripta-bundle","version":1,"secrets":[]}`))
	changes, err := bundle.Import(t.Context(), dst, bytes.NewReader(small), opts)
	require.NoError(t, err)
	assert.Empty(t, changes)
}

func TestDamagedBundles(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})
	opts := bundle.ImportOptions{Identities: []age.Identity{identity}}

	flipped := bytes.Clone(data)
	flipped[len(flipped)-5] ^= 0x01
	tests := map[string][]byte{
		"empty":         nil,
		"not age":       []byte("this is not an age file\n"),
		"truncated":     data[:len(data)/2],
		"header only":   data[:bytes.Index(data, []byte("\n---"))],
		"flipped bit":   flipped,
		"armor garbage": []byte(armor.Header + "\nnot base64 !!!\n" + armor.Footer + "\n"),
	}
	for name, damaged := range tests {
		t.Run(name, func(t *testing.T) {
			dst, srv := newStore(t)
			_, err := bundle.Import(t.Context(), dst, bytes.NewReader(damaged), opts)
			require.ErrorIs(t, err, bundle.ErrFormat)
			assert.Zero(t, srv.Calls("Encrypt"))
		})
	}
}

// If the new machine cannot seal, the import stops and says how far it
// got.
func TestImportStopsWhenSealingFails(t *testing.T) {
	src := sourceStore(t)
	recipient, identity := newKey(t)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}})

	dst, srv := newStore(t)
	srv.SealWith(creds.HeaderHostScoped) // no TPM2 on this one
	changes, err := bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: []age.Identity{identity}})
	require.ErrorIs(t, err, cripta.ErrNoTPM2)
	assert.Empty(t, changes)
	entries, err := dst.List()
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestParseRecipient(t *testing.T) {
	x := classicKey(t)
	pq, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	edPub, _ := sshKeys(t)
	rsaPub := sshRSAPublicKey(t)

	for name, s := range map[string]string{
		"age":         x.Recipient().String(),
		"age pq":      pq.Recipient().String(),
		"ssh ed25519": edPub,
		"ssh rsa":     rsaPub,
		"padded":      "  " + x.Recipient().String() + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			r, err := bundle.ParseRecipient(s)
			require.NoError(t, err)
			assert.NotNil(t, r)
		})
	}

	for name, s := range map[string]string{
		"empty":            "",
		"words":            "my laptop",
		"age private key":  x.String(),
		"ssh private key":  "-----BEGIN OPENSSH PRIVATE KEY-----",
		"mangled age":      "age1notarealkey",
		"mangled ssh":      "ssh-ed25519 AAAAnope",
		"unsupported ssh":  "ssh-dss AAAAB3NzaC1kc3MAAACBAJ",
		"ecdsa is not ssh": "ecdsa-sha2-nistp256 AAAA",
	} {
		t.Run(name, func(t *testing.T) {
			r, err := bundle.ParseRecipient(s)
			require.ErrorIs(t, err, cripta.ErrInvalid)
			assert.Nil(t, r)
			assert.NotContains(t, err.Error(), "AGE-SECRET-KEY-1", "a private key given by mistake is not echoed")
		})
	}
}

func TestParseRecipients(t *testing.T) {
	x := classicKey(t)
	edPub, _ := sshKeys(t)

	recipients, err := bundle.ParseRecipients(strings.NewReader(
		"# the new laptop\n\n" + x.Recipient().String() + "\n  " + edPub + "\n"))
	require.NoError(t, err)
	assert.Len(t, recipients, 2)

	_, err = bundle.ParseRecipients(strings.NewReader("# nobody\n\n"))
	require.ErrorIs(t, err, cripta.ErrInvalid)
	assert.ErrorContains(t, err, "no recipients")

	_, err = bundle.ParseRecipients(strings.NewReader(x.Recipient().String() + "\nnot a key\n"))
	require.ErrorIs(t, err, cripta.ErrInvalid)
	assert.ErrorContains(t, err, "line 2")
}

// sshKeys returns a fresh ed25519 pair in the formats ssh-keygen writes.
func sshKeys(t *testing.T) (public string, private []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(priv, "test key")
	require.NoError(t, err)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), pem.EncodeToMemory(block)
}

func sshRSAPublicKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func TestSSHKeys(t *testing.T) {
	src := sourceStore(t)
	public, private := sshKeys(t)

	recipient, err := bundle.ParseRecipient(public)
	require.NoError(t, err)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Prefix: "github"})

	identities, err := bundle.ParseIdentities(private, nil)
	require.NoError(t, err)
	dst, _ := newStore(t)
	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: identities})
	require.NoError(t, err)
	assertHolds(t, dst, "github")

	// Somebody else's SSH key does not open it.
	_, other := sshKeys(t)
	identities, err = bundle.ParseIdentities(other, nil)
	require.NoError(t, err)
	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: identities})
	assert.ErrorIs(t, err, bundle.ErrKey)
}

func TestEncryptedSSHKey(t *testing.T) {
	src := sourceStore(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test key", []byte("key passphrase"))
	require.NoError(t, err)
	private := pem.EncodeToMemory(block)

	recipient, err := bundle.ParseRecipient(string(ssh.MarshalAuthorizedKey(sshPub)))
	require.NoError(t, err)
	data := export(t, src, bundle.ExportOptions{Recipients: []age.Recipient{recipient}, Prefix: "github"})

	asked := 0
	identities, err := bundle.ParseIdentities(private, func() ([]byte, error) {
		asked++
		return []byte("key passphrase"), nil
	})
	require.NoError(t, err)
	assert.Zero(t, asked, "the passphrase is not asked for until the key is needed")

	dst, _ := newStore(t)
	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: identities})
	require.NoError(t, err)
	assert.Equal(t, 1, asked)
	assertHolds(t, dst, "github")

	// A wrong passphrase, and no way to ask for one.
	identities, err = bundle.ParseIdentities(private, func() ([]byte, error) { return []byte("nope"), nil })
	require.NoError(t, err)
	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: identities})
	require.Error(t, err)

	identities, err = bundle.ParseIdentities(private, nil)
	require.NoError(t, err)
	_, err = bundle.Import(t.Context(), dst, bytes.NewReader(data), bundle.ImportOptions{Identities: identities})
	require.Error(t, err)
	assert.ErrorContains(t, err, "passphrase-protected")
}

func TestParseIdentities(t *testing.T) {
	x := classicKey(t)

	pq, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	ids, err := bundle.ParseIdentities([]byte("# created: today\n# public key: "+x.Recipient().String()+"\n"+x.String()+"\n"+pq.String()+"\n"), nil)
	require.NoError(t, err)
	assert.Len(t, ids, 2)

	for name, data := range map[string][]byte{
		"empty":           nil,
		"words":           []byte("not a key\n"),
		"a public key":    []byte(x.Recipient().String() + "\n"),
		"mangled ssh key": []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"),
		"too large":       bytes.Repeat([]byte("x"), 2<<20),
	} {
		t.Run(name, func(t *testing.T) {
			ids, err := bundle.ParseIdentities(data, nil)
			require.ErrorIs(t, err, cripta.ErrInvalid)
			assert.Nil(t, ids)
			assert.NotContains(t, err.Error(), "AAAA", "key material is not echoed")
		})
	}
}

func TestKeyFileSizeLimit(t *testing.T) {
	_, err := bundle.ParseIdentities(bytes.Repeat([]byte("x"), 1<<20+1), nil)
	require.ErrorIs(t, err, cripta.ErrInvalid)
	assert.ErrorContains(t, err, "too large")
}

func TestActionNames(t *testing.T) {
	assert.Equal(t, "import", bundle.Imported.String())
	assert.Equal(t, "replace", bundle.Replaced.String())
	assert.Equal(t, "skip", bundle.Skipped.String())
}
