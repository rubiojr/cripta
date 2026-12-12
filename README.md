# cripta

Keeps secrets out of plain files without running a password manager.

cripta stores service tokens, logins, SSH keys, Wi-Fi keys and whatever else
you've got as systemd credentials, sealed with the machine's TPM2 and tied to
your user. It's a Go library and a small CLI. No daemon, no master password,
nothing to set up.

```
$ cripta set token github
Token:
stored github (token)

$ cripta get github
ghp_…
```

## What you need

- Linux with systemd 256 or later. Tested with 257 and 262. 256 should work,
  but I haven't tried it.
- A TPM 2.0. No TPM, no cripta: it won't fall back to the host key, it just
  refuses to store anything.

Not sure about your machine? `cripta doctor` checks it and tells you what to
fix.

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
cripta ls   [prefix]           list, without decrypting anything
cripta rm   <name>...          delete, no questions asked
cripta exec -e VAR=<name>[:field] -- <command>
cripta exec --env-file <file> -- <command>
cripta export [prefix] -o <file> (-r <key> | --passphrase)
cripta import <file> (-i <key-file> | --passphrase)
cripta doctor                  check the host
```

Names are paths: `github`, `mail/work`, `db/prod`.

Secrets don't go on the command line, where `ps` and your shell history
would keep them. `set` reads from stdin when piped and asks without echo
otherwise:

```
gh auth token | cripta set token github
cripta set login mail/work -u me@example.com      # asks for the password
cripta set ssh laptop ~/.ssh/id_ed25519
cripta set secret backup/keyfile --file luks.key  # byte for byte
```

### Scripts

`get` prints the value exactly as stored. You only get a trailing newline at
a terminal, so pipes and `$(…)` see clean data:

```
export GITHUB_TOKEN=$(cripta get github)
cripta get laptop | ssh-add -
cripta get mail/work username
cripta get mail/work --json | jq -r .fields.password
cripta ls --json | jq -r '.[].name'
```

Without a field, `get` prints the one that matters: the token, the password,
the private key or the Wi-Fi key.

Data goes to stdout, messages to stderr. Exit codes: 0 ok, 1 error, 2 usage,
3 secret or field not found.

### Environment variables

`exec` runs a command with secrets in its environment. They never touch your
shell:

```
cripta exec -e GITHUB_TOKEN=github -- gh repo list
cripta exec -e DB_USER=db/prod:username -e DB_PASS=db/prod -- ./migrate
```

A login has more than one field, so pick with `name:field`. `db/prod` alone
is the password.

Repeating flags gets old. For a project, put the mappings in a file:

```
$ cat .cripta.env
# what ./migrate needs
DB_USER=db/prod:username
DB_PASS=db/prod

$ cripta exec --env-file .cripta.env -- ./migrate
```

The file has names in it, not secrets, so commit it if you like. It does
decide which secrets a command gets, though, so read one you didn't write
before using it. cripta won't pick one up on its own. An `-e` for the same
variable wins over the file.

Not everything a command needs is a secret. Quote a value and it's passed
along as is, no lookup:

```
API_URL="https://api.example.com"
API_TOKEN=myapi
```

Single or double quotes, and no escapes: what's between them is the value.
Keep the actual secrets out of there, that's what the unquoted ones are for.

### Another machine, or a backup

The files only decrypt on the machine that made them. `export` packs secrets
into one file encrypted with [age](https://age-encryption.org), and `import`
seals them again wherever you open it:

```
new$ age-keygen -o key.txt                       # prints the public key
old$ cripta export -r age1pq1… -o secrets.age
new$ cripta import -i key.txt secrets.age
imported github (token)
imported mail/work (login)
```

No age key around? An SSH key works, and so does a passphrase:

```
cripta export -R ~/.ssh/id_ed25519.pub -o secrets.age
cripta import -i ~/.ssh/id_ed25519 secrets.age

cripta export --passphrase -o secrets.age        # asks twice
cripta import --passphrase secrets.age
```

`export mail/` takes only what's under `mail/`. `import` skips names you
already have unless you pass `--overwrite`, and `--dry-run` lists what's in
a bundle without storing anything.

It pipes too, as long as the key on the other side has no passphrase (stdin
is busy):

```
cripta export -R new-laptop.pub | ssh new-laptop cripta import -i .ssh/id_ed25519
```

Worth knowing before you rely on it:

- The TPM is out of the picture here. Whoever has the bundle and its key or
  passphrase has the secrets, on any machine. Delete it after importing, or
  keep it where you'd keep a password manager export.
- age doesn't say who made a file. Anyone with your public key can make a
  bundle for you, which is why `import` doesn't overwrite by default. Got
  one you didn't make? `--dry-run` first.
- `age1…` and SSH keys aren't post-quantum. `age1pq1…` keys, which is what a
  current `age-keygen` makes, and passphrases are. It matters for a backup
  you keep for years, not much for a file you delete in five minutes.
- No lock-in here either. A bundle is a plain age file with JSON inside:
  `age -d -i key.txt secrets.age`.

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

Starting a process that needs secrets? `Environ` takes the same `name[:field]`
references and gives you `VAR=value` entries. Each secret is decrypted once,
however many variables use it:

```go
env, err := store.Environ(ctx, map[string]string{
	"GITHUB_TOKEN": "github",
	"DB_USER":      "db/prod:username",
	"DB_PASS":      "db/prod",
})
cmd.Env = append(os.Environ(), env...)
```

`cripta.ParseEnv` reads a `.cripta.env` file into that map. Quoted values
work here too: ``"API_URL": `"https://api.example.com"` ``.

`Token`, `Login`, `SSHKey`, `WiFi` and `Generic` cover the built-in kinds.
Need your own? Any lowercase word works:

```go
store.Set(ctx, "myapp/session", cripta.Secret{
	Kind:   "oauth",
	Fields: map[string]string{"value": access, "refresh": refresh},
})
```

Export and import live in their own package, so apps that only read secrets
don't link age:

```go
import "code.rbel.co/rubiojr/cripta/bundle"

recipient, err := bundle.ParseRecipient("age1pq1…")
n, err := bundle.Export(ctx, store, w, bundle.ExportOptions{
	Recipients: []age.Recipient{recipient},
})

identities, err := bundle.ParseIdentities(keyFile, nil)
changes, err := bundle.Import(ctx, store, r, bundle.ImportOptions{
	Identities: identities,
})
```

A few more things worth knowing:

- A `Secret` doesn't print its values through `fmt` or `slog`, so it won't
  end up in your logs by accident.
- `store.Check(ctx)` is what `cripta doctor` runs.
- Errors to match on: `ErrNotFound`, `ErrInvalid`, `ErrNoTPM2`,
  `ErrUnavailable`, `ErrCorrupt`, `ErrTooLarge`.
- It's pure Go and doesn't run anything. It talks varlink to
  `/run/systemd/io.systemd.Credentials`, the same service `systemd-creds`
  uses when you run it unprivileged.

## How it's stored

```
~/.local/share/cripta/          0700, or $CRIPTA_DIR, or --dir
├── github.token.cred           0600
└── mail/
    └── work.login.cred
```

One file per secret, and each one is a plain systemd credential. The kind is
in the file name because every decrypt is a round trip to the TPM, and `ls`
shouldn't need one per secret.

No lock-in. `systemd-creds` reads the files without cripta:

```
$ systemd-creds --user decrypt ~/.local/share/cripta/github.token.cred -
{"v":1,"name":"github","kind":"token","fields":{"token":"ghp_…"}}
```

The name and kind are sealed inside too and checked on every read. Rename,
move or swap a file and it fails, instead of handing you the wrong secret.

Writes are atomic and go through a `.lock` file in the store, so the CLI and
your apps can share it.

## What it protects, and what it doesn't

It protects you from:

- The disk leaving the machine. The files don't decrypt without this TPM.
- Other users on the machine. Credentials are scoped to your UID.
- Downgrades. Every file has to be TPM2-sealed or it isn't used. A
  host-key-only or unencrypted credential planted in the store is refused.

It doesn't protect you from:

- Your own processes. Anything running as you can ask systemd to decrypt,
  same as it can read `~/.ssh`. There's no unlock step.
- root.

Also, the files don't work on another machine, and they don't survive a
cleared TPM or a lost `/var/lib/systemd/credential.secret`. Don't make this
store the only copy of something you can't get again: `cripta export` gives
you one that doesn't need the TPM.

## Hacking

```
make test        # unit tests, against a fake credential service
make check       # tests, vet, staticcheck, govulncheck
CRIPTA_TEST_REAL=1 go test -run TestReal ./...   # insist on the real service and TPM
```

`TestReal` runs on its own wherever the service and a TPM2 are around, and
skips elsewhere.
