package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
	"code.rbel.co/rubiojr/cripta/internal/creds"
	"code.rbel.co/rubiojr/cripta/internal/credstest"
)

// env is one test's world: a store, a fake credential service, and
// whether a person is at the terminal.
type env struct {
	t      *testing.T
	dir    string
	srv    *credstest.Server
	tty    bool   // stdin and stdout are terminals
	typed  string // what the person types at the hidden prompt
	execed []string
	envv   []string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return &env{t: t, dir: filepath.Join(t.TempDir(), "store"), srv: credstest.Start(t)}
}

func (e *env) deps() *util.Deps {
	return &util.Deps{
		Open: func(dir string) (*cripta.Store, error) {
			if dir == "" {
				dir = e.dir
			}
			return cripta.Open(cripta.WithDir(dir), cripta.WithSocket(e.srv.Socket))
		},
		StdinIsTerminal:  func() bool { return e.tty },
		StdoutIsTerminal: func() bool { return e.tty },
		ReadPassword:     func() (string, error) { return e.typed, nil },
		LookPath: func(file string) (string, error) {
			if file == "missing" {
				return "", errors.New(`exec: "missing": executable file not found in $PATH`)
			}
			return "/bin/" + file, nil
		},
		Exec: func(path string, argv, env []string) error {
			e.execed, e.envv = append([]string{path}, argv...), env
			return nil
		},
		Environ: func() []string { return []string{"KEEP=1", "GH=stale", "GHX=other"} },
	}
}

// run executes cripta in process with stdin as input.
func (e *env) run(stdin string, args ...string) (stdout, stderr string, code int) {
	e.t.Helper()
	var out, errb bytes.Buffer
	r := root(e.deps())
	r.Reader, r.Writer, r.ErrWriter = strings.NewReader(stdin), &out, &errb
	err := clirun.Run(e.t.Context(), r, append([]string{"cripta"}, args...))
	code = clirun.ExitCode("cripta", err, &errb)
	return out.String(), errb.String(), code
}

// ok runs a command that must succeed and returns its stdout.
func (e *env) ok(stdin string, args ...string) string {
	e.t.Helper()
	stdout, stderr, code := e.run(stdin, args...)
	require.Zero(e.t, code, "cripta %v: %s", args, stderr)
	return stdout
}

func TestTokenFromPipe(t *testing.T) {
	e := newEnv(t)
	stdout, stderr, code := e.run("ghp_abc\n", "set", "token", "github")
	require.Zero(t, code, stderr)
	assert.Empty(t, stdout, "set prints nothing a pipe could mistake for data")
	assert.Equal(t, "stored github (token)\n", stderr)

	assert.Equal(t, "ghp_abc", e.ok("", "get", "github"), "the trailing newline is dropped, none is added in a pipe")
	assert.Equal(t, "ghp_abc", e.ok("", "get", "github", "token"))

	e.tty = true
	assert.Equal(t, "ghp_abc\n", e.ok("", "get", "github"), "at a terminal the value gets a newline")
}

func TestTokenFromPrompt(t *testing.T) {
	e := newEnv(t)
	e.tty, e.typed = true, "typed-token"
	stdout, stderr, code := e.run("", "set", "token", "github")
	require.Zero(t, code, stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "Token: ")
	assert.NotContains(t, stderr, "typed-token")
	assert.Equal(t, "typed-token\n", e.ok("", "get", "github"))
}

func TestSecretsNeverComeFromArgv(t *testing.T) {
	e := newEnv(t)
	_, stderr, code := e.run("", "set", "token", "github", "ghp_on_the_command_line")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "want exactly one <name>")
	_, _, code = e.run("", "get", "github")
	assert.Equal(t, util.ExitNotFound, code)
}

func TestInputHandling(t *testing.T) {
	e := newEnv(t)
	file := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(file, []byte("line1\nline2\n\n"), 0o600))

	e.ok("", "set", "secret", "exact", "--file", file)
	assert.Equal(t, "line1\nline2\n\n", e.ok("", "get", "exact"), "--file stores byte for byte")

	e.ok("raw\n", "set", "secret", "stdin-exact", "-f", "-")
	assert.Equal(t, "raw\n", e.ok("", "get", "stdin-exact"))

	e.ok("windows\r\n", "set", "token", "crlf")
	assert.Equal(t, "windows", e.ok("", "get", "crlf"))

	e.ok("two\n\n", "set", "token", "twonl")
	assert.Equal(t, "two\n", e.ok("", "get", "twonl"), "only one newline is dropped")

	e.ok("\x00\xff\n", "set", "secret", "bin")
	assert.Equal(t, "\x00\xff", e.ok("", "get", "bin"))

	for _, empty := range []string{"", "\n"} {
		_, stderr, code := e.run(empty, "set", "token", "empty")
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, "empty secret")
	}
	_, stderr, code := e.run(strings.Repeat("x", 1024*1024+1), "set", "token", "huge")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "larger than")

	_, stderr, code = e.run("", "set", "secret", "nofile", "--file", filepath.Join(t.TempDir(), "absent"))
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "no such file")
}

func TestLogin(t *testing.T) {
	e := newEnv(t)
	e.ok("hunter2\n", "set", "login", "mail/work", "-u", "me@example.com", "--url", "https://mail.test", "-F", "note=a,b")

	assert.Equal(t, "hunter2", e.ok("", "get", "mail/work"))
	assert.Equal(t, "me@example.com", e.ok("", "get", "mail/work", "username"))
	assert.Equal(t, "a,b", e.ok("", "get", "mail/work", "note"), "a --field value keeps its commas")

	var got struct {
		Name, Kind string
		Fields     map[string]string
	}
	require.NoError(t, json.Unmarshal([]byte(e.ok("", "get", "mail/work", "--json")), &got))
	assert.Equal(t, "mail/work", got.Name)
	assert.Equal(t, "login", got.Kind)
	assert.Equal(t, map[string]string{
		"username": "me@example.com", "password": "hunter2", "url": "https://mail.test", "note": "a,b",
	}, got.Fields)

	// Piped, the username has to come from the flag.
	_, stderr, code := e.run("pw\n", "set", "login", "x")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--username is required")

	// At a terminal it is asked for.
	e.tty, e.typed = true, "typed-pw"
	_, stderr, code = e.run("asked@example.com\n", "set", "login", "asked")
	require.Zero(t, code, stderr)
	assert.Contains(t, stderr, "Username: ")
	assert.Contains(t, stderr, "Password: ")
	assert.Equal(t, "asked@example.com\n", e.ok("", "get", "asked", "username"))
	assert.Equal(t, "typed-pw\n", e.ok("", "get", "asked"))

	_, stderr, code = e.run("\n", "set", "login", "blank")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "username cannot be empty")
}

func TestWiFi(t *testing.T) {
	e := newEnv(t)
	e.ok("wpa-key\n", "set", "wifi", "home", "--ssid", "My Net")
	assert.Equal(t, "wpa-key", e.ok("", "get", "home"))
	assert.Equal(t, "My Net", e.ok("", "get", "home", "ssid"))

	_, stderr, code := e.run("k\n", "set", "wifi", "x")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--ssid is required")
}

func TestSSH(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	key := filepath.Join(dir, "id_ed25519")
	private := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----\n"
	require.NoError(t, os.WriteFile(key, []byte(private), 0o600))
	require.NoError(t, os.WriteFile(key+".pub", []byte("ssh-ed25519 AAAA me@host\n"), 0o644))

	e.ok("", "set", "ssh", "laptop", key)
	assert.Equal(t, private, e.ok("", "get", "laptop"), "the private key is stored byte for byte")
	assert.Equal(t, "ssh-ed25519 AAAA me@host", e.ok("", "get", "laptop", "public_key"))

	// Without a .pub next to it there is no public key, unless named.
	lone := filepath.Join(dir, "lone")
	require.NoError(t, os.WriteFile(lone, []byte(private), 0o600))
	e.ok("", "set", "ssh", "lone", lone)
	_, _, code := e.run("", "get", "lone", "public_key")
	assert.Equal(t, util.ExitNotFound, code)
	e.ok("", "set", "ssh", "lone", lone, "--public", key+".pub")
	assert.Equal(t, "ssh-ed25519 AAAA me@host", e.ok("", "get", "lone", "public_key"))

	e.ok("s3cret phrase\n", "set", "ssh", "locked", key, "--passphrase")
	assert.Equal(t, "s3cret phrase", e.ok("", "get", "locked", "passphrase"))

	_, stderr, code := e.run("", "set", "ssh", "pub", key+".pub")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "does not look like a private key")
	_, _, code = e.run("", "set", "ssh", "onlyname")
	assert.Equal(t, 2, code)
	_, stderr, code = e.run("", "set", "ssh", "gone", filepath.Join(dir, "absent"))
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "no such file")
}

func TestShowMasksSecrets(t *testing.T) {
	e := newEnv(t)
	e.ok("hunter2\n", "set", "login", "mail", "-u", "me@example.com", "-F", "pin=1234")
	out := e.ok("", "show", "mail")
	assert.Contains(t, out, "me@example.com")
	assert.Contains(t, out, "login")
	assert.NotContains(t, out, "hunter2")
	assert.NotContains(t, out, "1234", "fields show does not know are masked too")

	out = e.ok("", "show", "mail", "--reveal")
	assert.Contains(t, out, "hunter2")
	assert.Contains(t, out, "1234")

	e.ok("line1\nline2\nline3\n", "set", "secret", "multi", "-f", "-")
	out = e.ok("", "show", "multi", "--reveal")
	assert.Contains(t, out, "line1 … (2 more lines)")
	assert.NotContains(t, out, "line2")

	e.ok("\xff\xfe\n", "set", "secret", "bin")
	assert.Contains(t, e.ok("", "show", "bin", "--reveal"), "(binary, 2 bytes)")
	_, stderr, code := e.run("", "get", "bin", "--json")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "binary")
}

func TestList(t *testing.T) {
	e := newEnv(t)

	e.tty = true
	stdout, stderr, code := e.run("", "ls")
	require.Zero(t, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "no secrets yet")
	e.tty = false
	assert.Empty(t, e.ok("", "ls"))
	assert.JSONEq(t, `[]`, e.ok("", "ls", "--json"))

	e.ok("t\n", "set", "token", "github")
	e.ok("p\n", "set", "login", "mail/work", "-u", "u")
	e.ok("p\n", "set", "login", "mail/home", "-u", "u")
	e.ok("k\n", "set", "wifi", "home", "--ssid", "s")

	lines := strings.Split(strings.TrimSpace(e.ok("", "ls")), "\n")
	require.Len(t, lines, 4)
	for i, want := range []string{"github\ttoken\t", "home\twifi\t", "mail/home\tlogin\t", "mail/work\tlogin\t"} {
		assert.True(t, strings.HasPrefix(lines[i], want), lines[i])
	}
	assert.Equal(t, 2, strings.Count(e.ok("", "ls", "mail/"), "\n"))
	assert.Equal(t, 2, strings.Count(e.ok("", "list", "--kind", "login"), "\n"))
	assert.Equal(t, 1, strings.Count(e.ok("", "ls", "-k", "wifi"), "\n"))

	var entries []struct{ Name, Kind, Updated string }
	require.NoError(t, json.Unmarshal([]byte(e.ok("", "ls", "--json", "mail/")), &entries))
	require.Len(t, entries, 2)
	assert.Equal(t, "mail/home", entries[0].Name)
	assert.Equal(t, "login", entries[0].Kind)
	assert.Regexp(t, `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`, entries[0].Updated)

	e.tty = true
	table := e.ok("", "ls")
	assert.True(t, strings.HasPrefix(table, "NAME"), table)
	assert.Equal(t, 5, strings.Count(table, "\n"))
	_, stderr, _ = e.run("", "ls", "zzz")
	assert.Contains(t, stderr, "no secrets match")

	assert.Zero(t, e.srv.Calls("Decrypt"), "ls must not decrypt")
	_, _, code = e.run("", "ls", "a", "b")
	assert.Equal(t, 2, code)
}

func TestRemove(t *testing.T) {
	e := newEnv(t)
	for _, name := range []string{"a", "b", "c"} {
		e.ok("x\n", "set", "token", name)
	}
	stdout, stderr, code := e.run("", "rm", "a", "b")
	require.Zero(t, code, stderr)
	assert.Empty(t, stdout)
	assert.Equal(t, "deleted a\ndeleted b\n", stderr)
	assert.Equal(t, 1, strings.Count(e.ok("", "ls"), "\n"))

	_, stderr, code = e.run("", "remove", "nope", "c")
	assert.Equal(t, util.ExitNotFound, code)
	assert.Contains(t, stderr, "secret not found: nope")
	assert.Equal(t, "x", e.ok("", "get", "c"), "nothing after the missing name is touched")

	// A bad name stops rm before it deletes anything.
	_, _, code = e.run("", "rm", "c", "../etc")
	assert.Equal(t, 2, code)
	assert.Equal(t, "x", e.ok("", "get", "c"))

	_, _, code = e.run("", "rm")
	assert.Equal(t, 2, code)
}

func TestExec(t *testing.T) {
	e := newEnv(t)
	e.ok("ghp_abc\n", "set", "token", "github")
	e.ok("pw\n", "set", "login", "db/prod", "-u", "admin")

	decrypts := e.srv.Calls("Decrypt")
	e.ok("", "exec", "-e", "GH=github", "--env", "DB_USER=db/prod:username", "-e", "DB_PASS=db/prod",
		"--", "tool", "--flag", "arg")
	assert.Equal(t, []string{"/bin/tool", "tool", "--flag", "arg"}, e.execed)
	assert.Equal(t, []string{"KEEP=1", "GHX=other", "DB_PASS=pw", "DB_USER=admin", "GH=ghp_abc"}, e.envv,
		"a variable already in the environment is replaced, not shadowed")
	assert.Equal(t, decrypts+2, e.srv.Calls("Decrypt"), "two variables from one secret cost one decrypt")

	tests := []struct {
		name string
		args []string
		code int
		text string
	}{
		{"no command", []string{"exec", "-e", "A=github"}, 2, "want a command"},
		{"no env", []string{"exec", "--", "tool"}, 2, "at least one --env"},
		{"bad spec", []string{"exec", "-e", "github", "--", "tool"}, 2, "VAR=NAME[:FIELD]"},
		{"empty reference", []string{"exec", "-e", "A=", "--", "tool"}, 2, "VAR=NAME[:FIELD]"},
		{"bad variable", []string{"exec", "-e", "1A=github", "--", "tool"}, 2, `environment variable name "1A"`},
		{"bad name", []string{"exec", "-e", "A=../x", "--", "tool"}, 2, `name "../x"`},
		{"bad field", []string{"exec", "-e", "A=github:Bad Field", "--", "tool"}, 2, "field name"},
		{"same variable twice", []string{"exec", "-e", "A=github", "-e", "A=db/prod", "--", "tool"}, 2, "sets A twice"},
		{"missing secret", []string{"exec", "-e", "A=nope", "--", "tool"}, util.ExitNotFound, "not found"},
		{"missing field", []string{"exec", "-e", "A=github:nope", "--", "tool"}, util.ExitNotFound, "no field"},
		{"missing command", []string{"exec", "-e", "A=github", "--", "missing"}, 127, "not found in $PATH"},
		{"missing env file", []string{"exec", "--env-file", filepath.Join(t.TempDir(), "absent"), "--", "tool"}, 1, "no such file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e.execed = nil
			_, stderr, code := e.run("", tt.args...)
			assert.Equal(t, tt.code, code)
			assert.Contains(t, stderr, tt.text)
			assert.Nil(t, e.execed, "nothing runs unless every secret resolved")
		})
	}

	e.ok("a\x00b", "set", "secret", "nul", "-f", "-")
	e.execed = nil
	_, stderr, code := e.run("", "exec", "-e", "A=nul", "--", "tool")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "NUL byte")
	assert.Nil(t, e.execed)
}

func TestExecEnvFile(t *testing.T) {
	e := newEnv(t)
	e.ok("ghp_abc\n", "set", "token", "github")
	e.ok("pw\n", "set", "login", "db/prod", "-u", "admin")
	e.ok("other\n", "set", "token", "other")

	write := func(content string) string {
		t.Helper()
		file := filepath.Join(t.TempDir(), ".cripta.env")
		require.NoError(t, os.WriteFile(file, []byte(content), 0o644))
		return file
	}
	file := write("# what the tool needs\n\nGH=github\n  DB_USER = db/prod:username  \nDB_PASS=db/prod\n")

	e.ok("", "exec", "--env-file", file, "--", "tool")
	assert.Equal(t, []string{"/bin/tool", "tool"}, e.execed)
	assert.Equal(t, []string{"KEEP=1", "GHX=other", "DB_PASS=pw", "DB_USER=admin", "GH=ghp_abc"}, e.envv)

	// A flag wins over the file, and adds to it.
	e.ok("", "exec", "--env-file", file, "-e", "GH=other", "-e", "EXTRA=github", "--", "tool")
	assert.Equal(t, []string{"KEEP=1", "GHX=other", "DB_PASS=pw", "DB_USER=admin", "EXTRA=ghp_abc", "GH=other"}, e.envv)

	tests := []struct {
		name    string
		content string
		code    int
		text    string
	}{
		{"not a mapping", "GH=github\njust words\n", 2, "line 2"},
		{"bad variable", "9GH=github\n", 2, "line 1"},
		{"bad name", "\n\nGH=../../etc/passwd\n", 2, "line 3"},
		{"set twice", "GH=github\nGH=other\n", 2, "GH is set twice"},
		{"empty", "# nothing here\n", 2, "at least one --env"},
		{"missing secret", "GH=nope\n", util.ExitNotFound, "not found"},
		{"missing field", "GH=github:password\n", util.ExitNotFound, "no field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e.execed = nil
			file := write(tt.content)
			_, stderr, code := e.run("", "exec", "--env-file", file, "--", "tool")
			assert.Equal(t, tt.code, code, stderr)
			assert.Contains(t, stderr, tt.text)
			assert.Nil(t, e.execed)
		})
	}
	_, stderr, _ := e.run("", "exec", "--env-file", write("oops\n"), "--", "tool")
	assert.Contains(t, stderr, ".cripta.env", "a bad file is named in the error")
}

func TestGetErrors(t *testing.T) {
	e := newEnv(t)
	e.ok("x\n", "set", "token", "github")

	tests := []struct {
		name string
		args []string
		code int
		text string
	}{
		{"missing", []string{"get", "nope"}, util.ExitNotFound, "secret not found: nope"},
		{"missing field", []string{"get", "github", "password"}, util.ExitNotFound, `no field "password" (fields: token)`},
		{"no name", []string{"get"}, 2, "want <name>"},
		{"too many", []string{"get", "a", "b", "c"}, 2, "want <name>"},
		{"field with json", []string{"get", "github", "token", "--json"}, 2, "want <name>"},
		{"bad name", []string{"get", "../../etc/passwd"}, 2, "invalid name"},
		{"show missing", []string{"show", "nope"}, util.ExitNotFound, "not found"},
		{"show no name", []string{"show"}, 2, "want exactly one"},
		{"unknown command", []string{"frobnicate"}, 2, "unknown command"},
		{"bare set", []string{"set"}, 2, "missing command"},
		{"unknown kind", []string{"set", "card", "x"}, 2, `unknown command "card"`},
		{"unknown flag", []string{"get", "--nope", "x"}, 2, "flag provided but not defined"},
		{"bad field flag", []string{"set", "token", "x", "-F", "novalue"}, 2, "NAME=VALUE"},
		{"bad field name", []string{"set", "token", "x", "-F", "Bad Name=v"}, 2, "field name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := e.run("x\n", tt.args...)
			assert.Equal(t, tt.code, code, stderr)
			assert.Contains(t, stderr, tt.text)
			if tt.name != "bare set" {
				assert.Empty(t, stdout, "errors go to stderr only")
			}
		})
	}
}

func TestTamperedSecretIsAnError(t *testing.T) {
	e := newEnv(t)
	e.ok("x\n", "set", "token", "github")
	require.NoError(t, os.WriteFile(filepath.Join(e.dir, "github.token.cred"),
		[]byte(credstest.Blob(creds.HeaderNull, "github.token.cred", []byte("planted"))), 0o600))

	stdout, stderr, code := e.run("", "get", "github")
	assert.Equal(t, 1, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "cannot be trusted")
}

func TestDoctor(t *testing.T) {
	e := newEnv(t)
	stdout, stderr, code := e.run("", "doctor")
	require.Zero(t, code, stderr)
	assert.Regexp(t, `(?m)^ok\s+service`, stdout)
	assert.Regexp(t, `(?m)^ok\s+seal .*TPM2`, stdout)
	assert.Regexp(t, `(?m)^ok\s+store`, stdout)
	assert.NoDirExists(t, e.dir, "doctor must not create the store")

	// A host without a TPM: the service seals with the host key alone.
	e.srv.SealWith(creds.HeaderHostScoped)
	stdout, stderr, code = e.run("", "doctor")
	assert.Equal(t, 1, code)
	assert.Regexp(t, `(?m)^fail\s+seal`, stdout)
	assert.Contains(t, stdout, "fix: ")
	assert.Contains(t, stderr, "not ready")

	_, stderr, code = e.run("x\n", "set", "token", "github")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "TPM2 sealing unavailable")
	assert.Contains(t, stderr, "cripta doctor")
}

func TestDirFlag(t *testing.T) {
	e := newEnv(t)
	other := filepath.Join(t.TempDir(), "other")
	e.ok("x\n", "--dir", other, "set", "token", "elsewhere")
	assert.FileExists(t, filepath.Join(other, "elsewhere.token.cred"))
	assert.Empty(t, e.ok("", "ls"))
	assert.Equal(t, "x", e.ok("", "get", "elsewhere", "--dir", other))
}

func TestVersionAndHelp(t *testing.T) {
	e := newEnv(t)
	assert.Regexp(t, `^cripta \S+\n$`, e.ok("", "version"))

	help := e.ok("", "--help")
	for _, cmd := range []string{"set", "get", "show", "ls", "rm", "exec", "doctor", "version", "--dir"} {
		assert.Contains(t, help, cmd)
	}
	help = e.ok("", "set", "--help")
	for _, kind := range []string{"token", "login", "ssh", "wifi", "secret"} {
		assert.Contains(t, help, kind)
	}

	stdout, stderr, code := e.run("")
	assert.Equal(t, 2, code)
	assert.Contains(t, stdout, "COMMANDS")
	assert.Contains(t, stderr, "missing command")
}
