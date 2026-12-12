# cripta

Secrets sealed with systemd-creds and the TPM2. A Go library and a CLI for
service tokens, logins, SSH keys, Wi-Fi keys and whatever else shouldn't sit
in a plain file.

Each secret is one encrypted systemd credential, bound to this machine's
TPM2, its host key and your user. No daemon, no master password, no setup.

```
$ cripta set token github
Token:
stored github (token)

$ cripta get github
ghp_…
```

## Requirements

- Linux with systemd 256 or later. Tested with 257 and 262.
- A TPM 2.0. This is not optional: without one cripta refuses to store
  anything rather than fall back to the host key.

`cripta doctor` tells you if the host is good to go, and what to fix if not.

## Install

```
go install code.rbel.co/rubiojr/cripta/cmd/cripta@latest
```

## CLI

```
cripta set token  <name>                     service or API token
cripta set login  <name> -u <username>       username and password
cripta set ssh    <name> <private-key-file>  SSH key pair (picks up the .pub)
cripta set wifi   <name> --ssid <ssid>       Wi-Fi key
cripta set secret <name>                     anything else

cripta get  <name> [field]     print the secret, or one field
cripta show <name>             describe it, secrets masked (--reveal)
cripta ls   [prefix]           list; decrypts nothing
cripta rm   <name>...          delete
cripta exec -e VAR=<name>[:field] -- <command>
cripta exec --env-file <file> -- <command>
cripta doctor                  check the host
```

Names are paths: `github`, `mail/work`, `db/prod`.

Secrets never go on the command line. `set` reads them from stdin when
piped and asks without echo at a terminal:

```
gh auth token | cripta set token github
cripta set login mail/work -u me@example.com      # asks for the password
cripta set ssh laptop ~/.ssh/id_ed25519
cripta set secret backup/keyfile --file luks.key  # byte for byte
```

### In scripts

`get` writes the value exactly as stored and adds a newline only at a
terminal, so pipes and `$(…)` get clean data:

```
export GITHUB_TOKEN=$(cripta get github)
cripta get laptop | ssh-add -
cripta get mail/work username
cripta get mail/work --json | jq -r .fields.password
cripta ls --json | jq -r '.[].name'
```

`exec` puts secrets in a command's environment without them touching your
shell:

```
cripta exec -e GITHUB_TOKEN=github -- gh repo list
cripta exec -e DB_USER=db/prod:username -e DB_PASS=db/prod -- ./migrate
```

For a project, put the mappings in a file instead of repeating the flags:

```
$ cat .cripta.env
# what ./migrate needs
DB_USER=db/prod:username
DB_PASS=db/prod

$ cripta exec --env-file .cripta.env -- ./migrate
```

The file names secrets and holds none, so it can be committed. It also
decides which secrets a command gets, so read one you didn't write before
using it. cripta never picks one up on its own. An `-e` for the same variable
wins over the file.

Data goes to stdout, messages to stderr. Exit codes: 0 ok, 1 error, 2 usage,
3 secret or field not found.

## Library

```go
import "code.rbel.co/rubiojr/cripta"

store, err := cripta.Open()
if err != nil {
	return err
}

err = store.Set(ctx, "github", cripta.Token("ghp_…"))
err = store.Set(ctx, "mail/work", cripta.Login("me@example.com", "hunter2"))

secret, err := store.Get(ctx, "mail/work")
if errors.Is(err, cripta.ErrNotFound) {
	// …
}
secret.Value()                        // the password
secret.Field(cripta.FieldUsername)    // me@example.com

entries, err := store.List()          // names and kinds, no decryption
err = store.Delete("github")
```

To hand secrets to a process you start, `Environ` resolves the same
`name[:field]` references into `VAR=value` entries, decrypting each secret
once:

```go
env, err := store.Environ(ctx, map[string]string{
	"GITHUB_TOKEN": "github",
	"DB_USER":      "db/prod:username",
	"DB_PASS":      "db/prod",
})
cmd.Env = append(os.Environ(), env...)
```

`cripta.ParseEnv` reads the `.cripta.env` format into that map.

`cripta.Token`, `Login`, `SSHKey`, `WiFi` and `Generic` build the built-in
kinds. Any lowercase word works as a kind for your own:

```go
store.Set(ctx, "myapp/session", cripta.Secret{
	Kind:   "oauth",
	Fields: map[string]string{"value": access, "refresh": refresh},
})
```

A `Secret` never prints its values through `fmt` or `slog`. `store.Check(ctx)`
is what `cripta doctor` runs. Errors to match on: `ErrNotFound`, `ErrInvalid`,
`ErrNoTPM2`, `ErrUnavailable`, `ErrCorrupt`, `ErrTooLarge`.

The library is pure Go and runs nothing: it talks varlink to
`/run/systemd/io.systemd.Credentials`, the same service `systemd-creds` uses
when you run it unprivileged.

## How it's stored

```
~/.local/share/cripta/          0700, or $CRIPTA_DIR, or --dir
├── github.token.cred           0600
└── mail/
    └── work.login.cred
```

Each file is a plain systemd credential. The kind is in the file name so
listing doesn't need the TPM (every decrypt is a round trip to it). There's
no lock-in, `systemd-creds` reads them without cripta:

```
$ systemd-creds --user decrypt ~/.local/share/cripta/github.token.cred -
{"v":1,"name":"github","kind":"token","fields":{"token":"ghp_…"}}
```

The name and kind are sealed inside too, and checked on every read, so a
renamed, moved or swapped file fails instead of handing you the wrong secret.

Writes are atomic and serialized with a `.lock` file in the store, so the CLI
and any number of embedding apps can share it.

## What it protects, and what it doesn't

Protected:

- The disk leaving the machine. The files don't decrypt without this TPM.
- Other users on the machine. Credentials are scoped to your UID.
- Downgrades. Every file is checked to be TPM2-sealed before use. A
  host-key-only or null-key credential planted in the store is refused.

Not protected:

- Your own processes. Anything running as you can ask systemd to decrypt,
  same as it can read `~/.ssh`. There is no unlock step.
- root.

Secrets don't move between machines, and they don't survive a cleared TPM or
a lost `/var/lib/systemd/credential.secret`. Don't make cripta the only copy
of something you can't get again.

## Development

```
make test        # unit tests run against a fake credential service
make check       # tests, vet, staticcheck, govulncheck
CRIPTA_TEST_REAL=1 go test -run TestReal .   # must use the real service and TPM
```

`TestReal` runs on its own wherever the service and a TPM2 are available, and
skips elsewhere.
