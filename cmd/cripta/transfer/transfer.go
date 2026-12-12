// Package transfer implements "cripta export" and "cripta import".
package transfer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"filippo.io/age"
	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/bundle"
	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

// maxKeyFile bounds the key and recipient files read from disk.
const maxKeyFile = 1 << 20

// ExportCommand returns a fresh "export" command.
func ExportCommand(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:      "export",
		Usage:     "pack secrets into an encrypted file, to move or back up",
		ArgsUsage: "[prefix]",
		Description: `Secrets are sealed by this machine's TPM2 and do not work anywhere
else. export decrypts them and writes one file encrypted with age, which
"cripta import" opens on another machine. It is also a backup that
survives the TPM.

   cripta export -r age1pq1… -o secrets.age        # for an age key
   cripta export -R ~/.ssh/id_ed25519.pub -o s.age  # for an SSH key
   cripta export --passphrase -o secrets.age        # asks for a passphrase
   cripta export mail/ -p -o mail.age               # only names under mail/

Whoever has the file and its key or passphrase has every secret in it, on
any machine. Bundles for age1… and SSH keys are not post-quantum; prefer
an age1pq1… key or a passphrase for files you keep.`,
		Flags: []cli.Flag{
			&cli.StringSliceFlag{Name: "recipient", Aliases: []string{"r"}, Usage: "encrypt to this public `KEY`: age1pq1…, age1… or \"ssh-ed25519 AAAA…\"; repeatable"},
			&cli.StringSliceFlag{Name: "recipients-file", Aliases: []string{"R"}, Usage: "encrypt to the keys in `FILE`, one per line; an SSH .pub file works; repeatable"},
			&cli.BoolFlag{Name: "passphrase", Aliases: []string{"p"}, Usage: "encrypt with a passphrase, asked for or read from stdin"},
			&cli.StringFlag{Name: "output", Aliases: []string{"o"}, Usage: "write to `FILE` instead of stdout"},
			&cli.BoolFlag{Name: "armor", Aliases: []string{"a"}, Usage: "write ASCII instead of binary"},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() > 1 {
				return clirun.Usagef("export: want at most one [prefix]")
			}
			output, armor := cmd.String("output"), cmd.Bool("armor")
			if output == "" && !armor && d.StdoutIsTerminal() {
				return clirun.Usagef("export: a bundle is binary; write it with --output FILE, or add --armor")
			}
			recipients, err := recipients(cmd, d)
			if err != nil {
				return err
			}
			store, err := d.Store(cmd)
			if err != nil {
				return err
			}
			var buf bytes.Buffer
			n, err := bundle.Export(ctx, store, &buf, bundle.ExportOptions{
				Recipients: recipients,
				Prefix:     cmd.Args().First(),
				Armor:      armor,
			})
			if err != nil {
				return fail("export", err)
			}
			if err := write(cmd, output, buf.Bytes()); err != nil {
				return err
			}
			where := ""
			if output != "" {
				where = " to " + output
			}
			fmt.Fprintf(cmd.Root().ErrWriter, "exported %s%s\n", count(n), where)
			return nil
		},
	}
}

func count(n int) string {
	if n == 1 {
		return "1 secret"
	}
	return fmt.Sprintf("%d secrets", n)
}

// write puts the finished bundle where it was asked for. A file is
// created private, since its name alone says what it holds.
func write(cmd *cli.Command, output string, data []byte) error {
	if output == "" {
		_, err := cmd.Root().Writer.Write(data)
		return err
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// recipients collects who the export is for: keys, or a passphrase, never
// both.
func recipients(cmd *cli.Command, d *util.Deps) ([]age.Recipient, error) {
	keys, err := publicKeys(cmd)
	if err != nil {
		return nil, err
	}
	switch {
	case cmd.Bool("passphrase") && len(keys) > 0:
		return nil, clirun.Usagef("export: --passphrase cannot be combined with recipients")
	case cmd.Bool("passphrase"):
		passphrase, err := askPassphrase(cmd, d, true)
		if err != nil {
			return nil, err
		}
		r, err := bundle.PassphraseRecipient(passphrase)
		if err != nil {
			return nil, err
		}
		return []age.Recipient{r}, nil
	case len(keys) == 0:
		return nil, clirun.Usagef("export: say who can open it: --recipient KEY, --recipients-file FILE or --passphrase")
	}
	return keys, nil
}

// publicKeys reads the recipients given by key and by file.
func publicKeys(cmd *cli.Command) ([]age.Recipient, error) {
	var out []age.Recipient
	for _, key := range cmd.StringSlice("recipient") {
		r, err := bundle.ParseRecipient(key)
		if err != nil {
			return nil, clirun.Usagef("export: --recipient: %v", err)
		}
		out = append(out, r)
	}
	for _, file := range cmd.StringSlice("recipients-file") {
		data, err := readFile(file)
		if err != nil {
			return nil, err
		}
		rs, err := bundle.ParseRecipients(bytes.NewReader(data))
		if err != nil {
			return nil, clirun.Usagef("export: %s: %v", file, err)
		}
		out = append(out, rs...)
	}
	return out, nil
}

// askPassphrase reads a passphrase: typed twice without echo at a
// terminal when confirm is set, or the first line of stdin otherwise.
func askPassphrase(cmd *cli.Command, d *util.Deps, confirm bool) (string, error) {
	root := cmd.Root()
	if !d.StdinIsTerminal() {
		line, err := bufio.NewReader(io.LimitReader(root.Reader, maxKeyFile)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if line = strings.TrimRight(line, "\r\n"); line == "" {
			return "", errors.New("the passphrase is empty")
		}
		return line, nil
	}
	fmt.Fprint(root.ErrWriter, "Passphrase: ")
	first, err := d.ReadPassword()
	fmt.Fprintln(root.ErrWriter)
	if err != nil {
		return "", fmt.Errorf("reading passphrase: %w", err)
	}
	if first == "" {
		return "", errors.New("the passphrase is empty")
	}
	if !confirm {
		return first, nil
	}
	fmt.Fprint(root.ErrWriter, "Again: ")
	second, err := d.ReadPassword()
	fmt.Fprintln(root.ErrWriter)
	if err != nil {
		return "", fmt.Errorf("reading passphrase: %w", err)
	}
	if first != second {
		return "", errors.New("the passphrases do not match")
	}
	return first, nil
}

// ImportCommand returns a fresh "import" command.
func ImportCommand(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:      "import",
		Usage:     "seal the secrets of an exported file with this machine's TPM2",
		ArgsUsage: "[file]",
		Description: `Opens a file made by "cripta export" and stores its secrets here. The
file is read from stdin if not named.

   cripta import -i key.txt secrets.age             # an age identity file
   cripta import -i ~/.ssh/id_ed25519 secrets.age   # an SSH private key
   cripta import --passphrase secrets.age           # asks for the passphrase
   cripta import -i key.txt --dry-run secrets.age   # just show what is in it

Secrets that already exist are skipped unless --overwrite is given. A
file encrypted to a public key could come from anyone who knows that key,
so look at one of uncertain origin with --dry-run first.`,
		Flags: []cli.Flag{
			&cli.StringSliceFlag{Name: "identity", Aliases: []string{"i"}, Usage: "open with the private key in `FILE`: an age identity file or an SSH key; repeatable"},
			&cli.BoolFlag{Name: "passphrase", Aliases: []string{"p"}, Usage: "open with a passphrase, asked for or read from stdin"},
			&cli.BoolFlag{Name: "overwrite", Usage: "replace secrets that already exist"},
			&cli.BoolFlag{Name: "dry-run", Aliases: []string{"n"}, Usage: "list what would be imported and store nothing"},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			in, fromStdin, err := openBundle(cmd, d)
			if err != nil {
				return err
			}
			defer in.Close()
			identities, err := identities(cmd, d, fromStdin)
			if err != nil {
				return err
			}
			store, err := d.Store(cmd)
			if err != nil {
				return err
			}
			opts := bundle.ImportOptions{
				Identities: identities,
				Overwrite:  cmd.Bool("overwrite"),
				DryRun:     cmd.Bool("dry-run"),
			}
			changes, err := bundle.Import(ctx, store, in, opts)
			if opts.DryRun && err == nil {
				return list(cmd, d, changes)
			}
			report(cmd, changes)
			if err != nil {
				return fail("import", err)
			}
			return nil
		},
	}
}

// openBundle returns the bundle to read: the named file, or stdin, which
// then cannot also be asked for a passphrase.
func openBundle(cmd *cli.Command, d *util.Deps) (in io.ReadCloser, fromStdin bool, err error) {
	if cmd.Args().Len() > 1 {
		return nil, false, clirun.Usagef("import: want at most one [file]")
	}
	file := cmd.Args().First()
	switch fromStdin = file == "" || file == "-"; {
	case !fromStdin:
		in, err = os.Open(file)
		return in, false, err
	case cmd.Bool("passphrase"):
		return nil, true, clirun.Usagef("import: with --passphrase, name the file: stdin is needed for the passphrase")
	case d.StdinIsTerminal():
		return nil, true, clirun.Usagef("import: name a file, or pipe one in")
	}
	return io.NopCloser(cmd.Root().Reader), true, nil
}

// identities collects the keys to try. Prompts need the terminal, which a
// bundle arriving on stdin has taken.
func identities(cmd *cli.Command, d *util.Deps, bundleOnStdin bool) ([]age.Identity, error) {
	var out []age.Identity
	for _, file := range cmd.StringSlice("identity") {
		data, err := readFile(file)
		if err != nil {
			return nil, err
		}
		ask := func() ([]byte, error) {
			if bundleOnStdin || !d.StdinIsTerminal() {
				return nil, fmt.Errorf("%s is passphrase-protected; run import at a terminal and name the bundle file", file)
			}
			fmt.Fprintf(cmd.Root().ErrWriter, "Passphrase for %s: ", file)
			passphrase, err := d.ReadPassword()
			fmt.Fprintln(cmd.Root().ErrWriter)
			return []byte(passphrase), err
		}
		ids, err := bundle.ParseIdentities(data, ask)
		if err != nil {
			return nil, clirun.Usagef("import: %s: %v", file, err)
		}
		out = append(out, ids...)
	}
	if cmd.Bool("passphrase") {
		passphrase, err := askPassphrase(cmd, d, false)
		if err != nil {
			return nil, err
		}
		id, err := bundle.PassphraseIdentity(passphrase)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, clirun.Usagef("import: say how to open it: --identity FILE or --passphrase")
	}
	return out, nil
}

// list prints a dry run. The listing is the data here, so it goes to
// stdout: aligned under a header at a terminal, tab-separated in a pipe.
func list(cmd *cli.Command, d *util.Deps, changes []bundle.Change) error {
	if !d.StdoutIsTerminal() {
		for _, c := range changes {
			fmt.Fprintf(cmd.Root().Writer, "%s\t%s\t%s\n", c.Name, c.Kind, c.Action)
		}
		return nil
	}
	w := tabwriter.NewWriter(cmd.Root().Writer, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tKIND\tWOULD")
	for _, c := range changes {
		fmt.Fprintf(w, "%s\t%s\t%s\n", c.Name, c.Kind, c.Action)
	}
	return w.Flush()
}

// report says what an import did, one line per secret and a summary.
func report(cmd *cli.Command, changes []bundle.Change) {
	out := cmd.Root().ErrWriter
	tally := map[bundle.Action]int{}
	for _, c := range changes {
		tally[c.Action]++
		switch c.Action {
		case bundle.Imported:
			fmt.Fprintf(out, "imported %s (%s)\n", c.Name, c.Kind)
		case bundle.Replaced:
			fmt.Fprintf(out, "replaced %s (%s)\n", c.Name, c.Kind)
		default:
			fmt.Fprintf(out, "skipped %s, already here\n", c.Name)
		}
	}
	if tally[bundle.Skipped] > 0 {
		fmt.Fprintf(out, "%s skipped; --overwrite replaces them\n", count(tally[bundle.Skipped]))
	}
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxKeyFile {
		return nil, fmt.Errorf("%s is too large to be a key file", path)
	}
	return data, nil
}

// fail maps library errors for the command line.
func fail(what string, err error) error {
	switch {
	case errors.Is(err, cripta.ErrInvalid):
		return clirun.Usagef("%s: %v", what, err)
	case errors.Is(err, bundle.ErrKey):
		return fmt.Errorf("%w; check --identity or the passphrase", err)
	}
	return util.Fail(util.Hint(err))
}
