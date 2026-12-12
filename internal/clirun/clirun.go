// Package clirun runs urfave/cli v3 command trees with predictable exit
// codes: usage errors exit 2, other errors 1, and a SIGINT or SIGTERM
// cancels the context.
//
// Build a fresh tree for every run. A cli.Command keeps the state of its
// last parse, so one tree shared by two runs at once (say, a test running
// commands against a server started in the same process) races.
//
//	func main() { clirun.Execute(root()) }
package clirun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"

	"github.com/urfave/cli/v3"
)

// UsageError marks a mistake in how a command was invoked. It exits with
// status 2 instead of 1.
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

// Usagef returns a UsageError.
func Usagef(format string, args ...any) error {
	return &UsageError{Msg: fmt.Sprintf(format, args...)}
}

// Version reports the module version the binary was built from.
func Version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "devel"
}

// Execute runs root with os.Args and exits with ExitCode's status.
func Execute(root *cli.Command) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := Run(ctx, root, os.Args)
	stop()
	stderr := root.ErrWriter
	if stderr == nil {
		stderr = os.Stderr
	}
	os.Exit(ExitCode(root.Name, err, stderr))
}

// Run prepares root and runs it with args, whose first element is the
// program name. Tests call it with their own writers set on root.
//
// Prepared, the tree behaves the same everywhere:
//
//   - A flag error, an unknown command or a missing one is a UsageError
//     that names the command, and nothing else is printed for it.
//   - A command with subcommands and no Action prints its help and fails
//     when no subcommand is given.
//   - root.DefaultCommand runs only when the first argument is a flag other
//     than -h or --help, with every argument passed on: with "serve",
//     "app --port 8900" is "app serve --port 8900", which suits service
//     managers that append flags. Bare "app" prints help and fails, and an
//     unknown name stays an unknown command.
//   - Repeatable flags take each value whole: "--file a,b.txt" is one file.
//   - Errors come back to the caller; the library never exits.
func Run(ctx context.Context, root *cli.Command, args []string) error {
	if len(args) == 0 {
		args = []string{root.Name}
	}
	def := root.DefaultCommand
	root.DefaultCommand = ""
	if def != "" && len(args) > 1 && strings.HasPrefix(args[1], "-") && !isHelp(args[1]) {
		args = append([]string{args[0], def}, args[1:]...)
	}
	root.ExitErrHandler = func(context.Context, *cli.Command, error) {}
	prepare(root, root.Name, nil)
	return root.Run(ctx, args)
}

func isHelp(arg string) bool {
	switch arg {
	case "-h", "--h", "-help", "--help":
		return true
	}
	return false
}

// prepare sets the usage-error and missing-command handling on c and
// every command below it. prog is the root's name and path the names below
// the root that lead to c.
func prepare(c *cli.Command, prog string, path []string) {
	where := ""
	if len(path) > 0 {
		where = strings.Join(path, " ") + ": "
	}
	full := strings.Join(append([]string{prog}, path...), " ")
	c.DisableSliceFlagSeparator = true
	c.OnUsageError = func(_ context.Context, _ *cli.Command, err error, _ bool) error {
		return Usagef("%s%v (see %s --help)", where, err, full)
	}
	if len(c.Commands) > 0 && c.Action == nil {
		c.Action = func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Present() {
				return Usagef("%sunknown command %q (see %s --help)", where, cmd.Args().First(), full)
			}
			_ = cli.ShowSubcommandHelp(cmd)
			return Usagef("%smissing command", where)
		}
	}
	for _, s := range c.Commands {
		prepare(s, prog, append(slices.Clip(path), s.Name))
	}
}

// ExitCode prints err, if any, prefixed with name, and maps it to a status:
// 0 for nil, 2 for a UsageError, a cli.ExitCoder's own code, and 1 for
// anything else.
func ExitCode(name string, err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	if ue, ok := errors.AsType[*UsageError](err); ok {
		fmt.Fprintf(stderr, "%s: %s\n", name, ue.Msg)
		return 2
	}
	if ec, ok := errors.AsType[cli.ExitCoder](err); ok {
		if msg := err.Error(); msg != "" {
			fmt.Fprintf(stderr, "%s: %s\n", name, msg)
		}
		return ec.ExitCode()
	}
	fmt.Fprintf(stderr, "%s: %s\n", name, err)
	return 1
}
