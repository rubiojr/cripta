// Package execcmd implements "cripta exec".
package execcmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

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
   cripta exec -e DB_USER=db/prod:username -e DB_PASS=db/prod -- ./migrate

--env-file reads the same mappings from a file, one per line, with #
comments. It names secrets and should hold none, so it can live next to
the code. An --env for the same variable wins over the file.

   cripta exec --env-file .cripta.env -- make deploy

A quoted value in the file is not a secret: it is passed as it is, for
the settings that go with the secrets. There are no escapes.

   API_URL="https://api.example.com"
   API_TOKEN=myapi

The file decides which secrets the command gets: read one you did not
write before using it.`,
		Flags: []cli.Flag{
			&cli.StringSliceFlag{
				Name:    "env",
				Aliases: []string{"e"},
				Usage:   "set a variable from a secret, as `VAR=REF`; REF is NAME or NAME:FIELD; repeatable",
			},
			&cli.StringFlag{
				Name:  "env-file",
				Usage: "read VAR=REF and VAR=\"value\" lines from `FILE`",
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if !cmd.Args().Present() {
				return clirun.Usagef("exec: want a command to run after --")
			}
			vars, err := mappings(cmd)
			if err != nil {
				return err
			}
			store, err := d.Store(cmd)
			if err != nil {
				return err
			}
			secrets, err := store.Environ(ctx, vars)
			if err != nil {
				return fail(err)
			}
			env := d.Environ()
			for _, kv := range secrets {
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

// mappings collects variable to secret references from --env-file, then
// from --env, which wins.
func mappings(cmd *cli.Command) (map[string]string, error) {
	vars := map[string]string{}
	if file := cmd.String("env-file"); file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if vars, err = cripta.ParseEnv(f); err != nil {
			return nil, fail(fmt.Errorf("%s: %w", file, err))
		}
	}
	flags := map[string]bool{}
	for _, spec := range cmd.StringSlice("env") {
		variable, ref, ok := strings.Cut(spec, "=")
		if !ok || variable == "" || ref == "" {
			return nil, clirun.Usagef("exec: --env wants VAR=NAME[:FIELD], got %q", spec)
		}
		if flags[variable] {
			return nil, clirun.Usagef("exec: --env sets %s twice", variable)
		}
		flags[variable] = true
		vars[variable] = ref
	}
	if len(vars) == 0 {
		return nil, clirun.Usagef("exec: want at least one --env, or an --env-file that sets something")
	}
	return vars, nil
}

// fail maps library errors for the command line: a bad mapping is a usage
// error, a missing secret or field exits 3.
func fail(err error) error {
	if errors.Is(err, cripta.ErrInvalid) {
		return clirun.Usagef("exec: %v", err)
	}
	return util.Fail(util.Hint(err))
}

// setenv adds kv to env, dropping any earlier value of the variable:
// with duplicates, getenv in the command would return the first one.
func setenv(env []string, kv string) []string {
	variable, _, _ := strings.Cut(kv, "=")
	env = slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, variable+"=") })
	return append(env, kv)
}
