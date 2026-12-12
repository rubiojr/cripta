package cripta_test

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"code.rbel.co/rubiojr/cripta"
)

func TestEnviron(t *testing.T) {
	store, srv := newStore(t)
	require.NoError(t, store.Set(t.Context(), "github", cripta.Token("ghp_abc")))
	require.NoError(t, store.Set(t.Context(), "db/prod",
		cripta.Login("admin", "p=w d").With(cripta.FieldURL, "postgres://db.test")))
	require.NoError(t, store.Set(t.Context(), "home", cripta.WiFi("My Net", "wpa")))

	decrypts := srv.Calls("Decrypt")
	env, err := store.Environ(t.Context(), map[string]string{
		"GITHUB_TOKEN": "github",
		"DB_USER":      "db/prod:username",
		"DB_PASS":      "db/prod",
		"DB_URL":       "db/prod:url",
		"_wifi2":       "home:ssid",
	})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"DB_PASS=p=w d",
		"DB_URL=postgres://db.test",
		"DB_USER=admin",
		"GITHUB_TOKEN=ghp_abc",
		"_wifi2=My Net",
	}, env, "sorted by variable, values untouched")
	assert.Equal(t, decrypts+3, srv.Calls("Decrypt"), "each secret is decrypted once")

	env, err = store.Environ(t.Context(), nil)
	require.NoError(t, err)
	assert.Empty(t, env)
}

func TestEnvironErrors(t *testing.T) {
	store, srv := newStore(t)
	require.NoError(t, store.Set(t.Context(), "github", cripta.Token("ghp_abc")))
	require.NoError(t, store.Set(t.Context(), "nul", cripta.Generic("a\x00b")))

	tests := []struct {
		name string
		vars map[string]string
		want error
		text string
	}{
		{"bad variable", map[string]string{"1A": "github"}, cripta.ErrInvalid, `"1A"`},
		{"variable with equals", map[string]string{"A=B": "github"}, cripta.ErrInvalid, `"A=B"`},
		{"empty variable", map[string]string{"": "github"}, cripta.ErrInvalid, `""`},
		{"empty reference", map[string]string{"A": ""}, cripta.ErrInvalid, "A: "},
		{"bad name", map[string]string{"A": "../x"}, cripta.ErrInvalid, "A: "},
		{"bad field", map[string]string{"A": "github:No Good"}, cripta.ErrInvalid, "field name"},
		{"empty field", map[string]string{"A": "github:"}, cripta.ErrInvalid, "field name"},
		{"missing secret", map[string]string{"A": "nope"}, cripta.ErrNotFound, "A: "},
		{"missing field", map[string]string{"A": "github:password"}, cripta.ErrNotFound, `github has no field "password"`},
		{"NUL byte", map[string]string{"A": "nul"}, cripta.ErrInvalid, "NUL byte"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, err := store.Environ(t.Context(), tt.vars)
			require.ErrorIs(t, err, tt.want)
			assert.ErrorContains(t, err, tt.text)
			assert.Nil(t, env)
		})
	}

	// One bad entry stops everything before the first decrypt, and a
	// missing secret yields no partial result.
	decrypts := srv.Calls("Decrypt")
	_, err := store.Environ(t.Context(), map[string]string{"A": "github", "Z": "../bad"})
	require.ErrorIs(t, err, cripta.ErrInvalid)
	assert.Equal(t, decrypts, srv.Calls("Decrypt"), "nothing is decrypted for a malformed mapping")

	env, err := store.Environ(t.Context(), map[string]string{"A": "github", "Z": "nope"})
	require.ErrorIs(t, err, cripta.ErrNotFound)
	assert.Nil(t, env)
}

func TestParseEnv(t *testing.T) {
	vars, err := cripta.ParseEnv(strings.NewReader(`# what ./migrate needs

DB_USER=db/prod:username
  DB_PASS = db/prod
	# indented comment
GITHUB_TOKEN=github` + "\r\n"))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"DB_USER":      "db/prod:username",
		"DB_PASS":      "db/prod",
		"GITHUB_TOKEN": "github",
	}, vars)

	vars, err = cripta.ParseEnv(strings.NewReader(""))
	require.NoError(t, err)
	assert.Empty(t, vars)

	tests := []struct {
		name  string
		input string
		text  string
	}{
		{"no equals", "A=github\nwords\n", "line 2"},
		{"bad variable", "9A=github\n", "line 1"},
		{"spaced variable", "MY VAR=github\n", "line 1"},
		{"export prefix", "export A=github\n", "line 1"},
		{"empty reference", "A=\n", "line 1"},
		{"bad name", "\n\nA=../x\n", "line 3"},
		{"quoted", `A="github"` + "\n", "line 1"},
		{"bad field", "A=github:Bad\n", "line 1"},
		{"set twice", "A=github\nB=x\nA=other\n", "A is set twice"},
		{"line too long", "A=" + strings.Repeat("x", 100_000) + "\n", "line too long"},
		{"file too large", strings.Repeat("# comment line\n", 80_000), "larger than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars, err := cripta.ParseEnv(strings.NewReader(tt.input))
			require.ErrorIs(t, err, cripta.ErrInvalid)
			assert.ErrorContains(t, err, tt.text)
			assert.Nil(t, vars)
		})
	}

	// A failing reader is not the caller's mistake.
	broken := errors.New("disk on fire")
	_, err = cripta.ParseEnv(iotest.ErrReader(broken))
	require.ErrorIs(t, err, broken)
	assert.NotErrorIs(t, err, cripta.ErrInvalid)
}

func TestParseEnvFeedsEnviron(t *testing.T) {
	store, _ := newStore(t)
	require.NoError(t, store.Set(t.Context(), "db/prod", cripta.Login("admin", "pw")))

	vars, err := cripta.ParseEnv(strings.NewReader("DB_USER=db/prod:username\nDB_PASS=db/prod\n"))
	require.NoError(t, err)
	env, err := store.Environ(t.Context(), vars)
	require.NoError(t, err)
	assert.Equal(t, []string{"DB_PASS=pw", "DB_USER=admin"}, env)
}
