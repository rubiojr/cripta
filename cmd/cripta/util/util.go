// Package util holds what cripta's commands share: their dependencies,
// secret input, and the mapping from errors to exit codes.
package util

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

// ExitNotFound is the exit status when a secret or field does not exist.
const ExitNotFound = 3

// maxInput bounds secrets read from stdin or a file; it matches the
// largest credential systemd accepts.
const maxInput = 1024 * 1024

// Deps is everything commands take from the outside world. Tests swap it.
type Deps struct {
	// Open returns the store in dir, or the default store when dir is "".
	Open func(dir string) (*cripta.Store, error)
	// StdinIsTerminal and StdoutIsTerminal say whether a person is there.
	StdinIsTerminal  func() bool
	StdoutIsTerminal func() bool
	// ReadPassword reads a line from the terminal without echo.
	ReadPassword func() (string, error)
	// LookPath and Exec find and replace the process with a command.
	LookPath func(file string) (string, error)
	Exec     func(path string, argv, env []string) error
	Environ  func() []string
}

// SystemDeps returns the real thing.
func SystemDeps() *Deps {
	return &Deps{
		Open: func(dir string) (*cripta.Store, error) {
			if dir == "" {
				return cripta.Open()
			}
			return cripta.Open(cripta.WithDir(dir))
		},
		StdinIsTerminal:  func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		StdoutIsTerminal: func() bool { return term.IsTerminal(int(os.Stdout.Fd())) },
		ReadPassword: func() (string, error) {
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			return string(b), err
		},
		LookPath: exec.LookPath,
		Exec:     syscall.Exec,
		Environ:  os.Environ,
	}
}

// Store opens the store the --dir flag selects.
func (d *Deps) Store(cmd *cli.Command) (*cripta.Store, error) {
	return d.Open(cmd.String("dir"))
}

// Path returns the command's name without the program's: "set token".
func Path(cmd *cli.Command) string {
	return strings.TrimPrefix(cmd.FullName(), cmd.Root().Name+" ")
}

// OneName returns the command's only argument, which must be a valid
// secret name.
func OneName(cmd *cli.Command) (string, error) {
	if cmd.Args().Len() != 1 {
		return "", clirun.Usagef("%s: want exactly one <name>", Path(cmd))
	}
	return Name(cmd.Args().First())
}

// Name checks a secret name given on the command line.
func Name(name string) (string, error) {
	if !cripta.ValidName(name) {
		return "", clirun.Usagef(`invalid name %q: use letters, digits and "._@+-", separated by "/"`, name)
	}
	return name, nil
}

// Fail maps library errors to exit codes: a missing secret exits 3.
func Fail(err error) error {
	if errors.Is(err, cripta.ErrNotFound) {
		return cli.Exit(err.Error(), ExitNotFound)
	}
	return err
}

// FileFlag is the --file flag of commands that store one secret value.
func FileFlag() cli.Flag {
	return &cli.StringFlag{
		Name:    "file",
		Aliases: []string{"f"},
		Usage:   "read the secret from `FILE`, byte for byte (- for stdin)",
	}
}

// ReadSecret gets a secret value without it ever appearing in argv. With
// --file it is the file's exact content. Otherwise it is stdin when piped,
// or a hidden prompt at a terminal, minus one trailing newline.
func (d *Deps) ReadSecret(cmd *cli.Command, prompt string) (string, error) {
	root := cmd.Root()
	if file := cmd.String("file"); file != "" {
		if file == "-" {
			return readAll(root.Reader)
		}
		return ReadFile(file)
	}
	if !d.StdinIsTerminal() {
		s, err := readAll(root.Reader)
		if err != nil {
			return "", err
		}
		return checkValue(trimNewline(s))
	}
	fmt.Fprintf(root.ErrWriter, "%s: ", prompt)
	s, err := d.ReadPassword()
	fmt.Fprintln(root.ErrWriter)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", strings.ToLower(prompt), err)
	}
	return checkValue(s)
}

// Ask returns value if set. Otherwise it prompts for a visible line at a
// terminal, and fails with a usage error naming flag elsewhere.
func (d *Deps) Ask(cmd *cli.Command, value, prompt, flag string) (string, error) {
	if value != "" {
		return value, nil
	}
	if !d.StdinIsTerminal() {
		return "", clirun.Usagef("%s: --%s is required when stdin is not a terminal", Path(cmd), flag)
	}
	root := cmd.Root()
	fmt.Fprintf(root.ErrWriter, "%s: ", prompt)
	line, err := bufio.NewReader(root.Reader).ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("reading %s: %w", strings.ToLower(prompt), err)
	}
	if line = strings.TrimSpace(line); line == "" {
		return "", clirun.Usagef("%s: %s cannot be empty", Path(cmd), strings.ToLower(prompt))
	}
	return line, nil
}

// ReadFile reads a whole file, refusing anything too large to store.
func ReadFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readAll(f)
}

func readAll(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxInput {
		return "", fmt.Errorf("input is larger than %d bytes", maxInput)
	}
	return checkValue(string(b))
}

func checkValue(s string) (string, error) {
	if s == "" {
		return "", errors.New("refusing to store an empty secret")
	}
	return s, nil
}

func trimNewline(s string) string {
	s = strings.TrimSuffix(s, "\n")
	return strings.TrimSuffix(s, "\r")
}

// FieldFlag is the repeatable --field flag for extra, non-secret fields.
func FieldFlag() cli.Flag {
	return &cli.StringSliceFlag{
		Name:    "field",
		Aliases: []string{"F"},
		Usage:   "extra non-secret field `NAME=VALUE`, repeatable",
	}
}

// WithFields adds the --field values to secret.
func WithFields(cmd *cli.Command, secret cripta.Secret) (cripta.Secret, error) {
	for _, kv := range cmd.StringSlice("field") {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			return secret, clirun.Usagef("%s: --field wants NAME=VALUE, got %q", Path(cmd), kv)
		}
		secret = secret.With(name, value)
	}
	return secret, nil
}

// Save stores secret under name and confirms on stderr.
func (d *Deps) Save(ctx context.Context, cmd *cli.Command, name string, secret cripta.Secret) error {
	secret, err := WithFields(cmd, secret)
	if err != nil {
		return err
	}
	store, err := d.Store(cmd)
	if err != nil {
		return err
	}
	if err := store.Set(ctx, name, secret); err != nil {
		if errors.Is(err, cripta.ErrInvalid) {
			return clirun.Usagef("%v", err)
		}
		return Hint(err)
	}
	fmt.Fprintf(cmd.Root().ErrWriter, "stored %s (%s)\n", name, secret.Kind)
	return nil
}

// Hint points at doctor when the host, not the request, is the problem.
func Hint(err error) error {
	if errors.Is(err, cripta.ErrNoTPM2) || errors.Is(err, cripta.ErrUnavailable) {
		return fmt.Errorf("%w\nrun `cripta doctor` to see what is missing", err)
	}
	return err
}

// Load fetches a secret, mapping errors for the command line.
func (d *Deps) Load(ctx context.Context, cmd *cli.Command, name string) (cripta.Secret, error) {
	store, err := d.Store(cmd)
	if err != nil {
		return cripta.Secret{}, err
	}
	secret, err := store.Get(ctx, name)
	if err != nil {
		return cripta.Secret{}, Fail(Hint(err))
	}
	return secret, nil
}
