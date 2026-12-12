// Package execcmd implements "cripta exec".
package execcmd

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Command returns a fresh "exec" command.
func Command(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:      "exec",
		Usage:     "run a command with secrets in its environment",
		ArgsUsage: "-- <command> [args...]",
		Description: `Each --env maps a variable to a secret, or to one of its fields with
name:field. The command replaces cripta, so signals and the exit status
are its own. Nothing is written to disk.

   cripta exec -e GITHUB_TOKEN=github -- gh repo list
   cripta exec -e DB_USER=db/prod:username -e DB_PASS=db/prod -- ./migrate`,
		Flags: []cli.Flag{
			&cli.StringSliceFlag{
				Name:     "env",
				Aliases:  []string{"e"},
				Usage:    "set `VAR=NAME[:FIELD]` from a secret, repeatable",
				Required: true,
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if !cmd.Args().Present() {
				return clirun.Usagef("exec: want a command to run after --")
			}
			env := d.Environ()
			for _, spec := range cmd.StringSlice("env") {
				kv, err := resolve(ctx, cmd, d, spec)
				if err != nil {
					return err
				}
				env = setenv(env, kv)
			}
			argv := cmd.Args().Slice()
			path, err := d.LookPath(argv[0])
			if err != nil {
				return cli.Exit(err.Error(), 127)
			}
			if err := d.Exec(path, argv, env); err != nil {
				return cli.Exit(fmt.Sprintf("exec %s: %v", path, err), 126)
			}
			return nil
		},
	}
}

// setenv adds kv to env, dropping any earlier value of the variable:
// with duplicates, getenv in the command would return the first one.
func setenv(env []string, kv string) []string {
	variable, _, _ := strings.Cut(kv, "=")
	env = slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, variable+"=") })
	return append(env, kv)
}

// resolve turns VAR=NAME[:FIELD] into VAR=value.
func resolve(ctx context.Context, cmd *cli.Command, d *util.Deps, spec string) (string, error) {
	variable, ref, ok := strings.Cut(spec, "=")
	if !ok || !envNameRE.MatchString(variable) || ref == "" {
		return "", clirun.Usagef("exec: --env wants VAR=NAME[:FIELD], got %q", spec)
	}
	ref, field, hasField := strings.Cut(ref, ":")
	name, err := util.Name(ref)
	if err != nil {
		return "", err
	}
	secret, err := d.Load(ctx, cmd, name)
	if err != nil {
		return "", err
	}
	if !hasField {
		field = secret.Kind.Primary()
	}
	value, ok := secret.Fields[field]
	if !ok {
		return "", cli.Exit(fmt.Sprintf("%s has no field %q", name, field), util.ExitNotFound)
	}
	if strings.ContainsRune(value, 0) {
		return "", fmt.Errorf("%s:%s holds a NUL byte and cannot go in the environment", name, field)
	}
	return variable + "=" + value, nil
}
