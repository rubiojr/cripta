// Package get implements "cripta get" and "cripta show".
package get

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

// Command returns a fresh "get" command.
func Command(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:      "get",
		Usage:     "print a secret, or one of its fields",
		ArgsUsage: "<name> [field]",
		Description: `Without a field, prints the one that matters: the token, the password,
the private key or the Wi-Fi key. The value is written as stored, so it
is safe to pipe; a newline is added only when stdout is a terminal.

   export GITHUB_TOKEN=$(cripta get github)
   cripta get mail/work username
   cripta get mail/work --json | jq -r .fields.password

Exits 3 if the secret or the field does not exist.`,
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "json", Usage: "print the kind and every field as JSON"},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			n := cmd.Args().Len()
			if n < 1 || n > 2 || (n == 2 && cmd.Bool("json")) {
				return clirun.Usagef("get: want <name> [field], or <name> --json")
			}
			name, err := util.Name(cmd.Args().First())
			if err != nil {
				return err
			}
			secret, err := d.Load(ctx, cmd, name)
			if err != nil {
				return err
			}
			if cmd.Bool("json") {
				return writeJSON(cmd, name, secret)
			}
			field := secret.Kind.Primary()
			if n == 2 {
				field = cmd.Args().Get(1)
			}
			return writeField(cmd, d, name, secret, field)
		},
	}
}

// writeField prints one value exactly as stored. Only a terminal gets a
// newline after it.
func writeField(cmd *cli.Command, d *util.Deps, name string, secret cripta.Secret, field string) error {
	value, ok := secret.Fields[field]
	if !ok {
		return cli.Exit(fmt.Sprintf("%s has no field %q (fields: %s)",
			name, field, strings.Join(fieldNames(secret), ", ")), util.ExitNotFound)
	}
	out := cmd.Root().Writer
	fmt.Fprint(out, value)
	if d.StdoutIsTerminal() && !strings.HasSuffix(value, "\n") {
		fmt.Fprintln(out)
	}
	return nil
}

func fieldNames(s cripta.Secret) []string { return slices.Sorted(maps.Keys(s.Fields)) }

func writeJSON(cmd *cli.Command, name string, s cripta.Secret) error {
	for field, value := range s.Fields {
		if !utf8.ValidString(value) {
			return fmt.Errorf("field %q of %s is binary and has no JSON form; use `cripta get %s %s`",
				field, name, name, field)
		}
	}
	enc := json.NewEncoder(cmd.Root().Writer)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Name   string            `json:"name"`
		Kind   cripta.Kind       `json:"kind"`
		Fields map[string]string `json:"fields"`
	}{name, s.Kind, s.Fields})
}

// public are the fields "show" prints in the clear. Everything else,
// including fields it has never heard of, is masked.
var public = map[string]bool{
	cripta.FieldUsername:  true,
	cripta.FieldURL:       true,
	cripta.FieldSSID:      true,
	cripta.FieldPublicKey: true,
}

// ShowCommand returns a fresh "show" command.
func ShowCommand(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:      "show",
		Usage:     "describe a secret, with its secret fields masked",
		ArgsUsage: "<name>",
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "reveal", Usage: "print secret fields too"},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			name, err := util.OneName(cmd)
			if err != nil {
				return err
			}
			secret, err := d.Load(ctx, cmd, name)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.Root().Writer, 0, 0, 2, ' ', 0)
			fmt.Fprintf(w, "name\t%s\n", name)
			fmt.Fprintf(w, "kind\t%s\n", secret.Kind)
			for _, field := range fieldNames(secret) {
				fmt.Fprintf(w, "%s\t%s\n", field, display(field, secret.Fields[field], cmd.Bool("reveal")))
			}
			return w.Flush()
		},
	}
}

// display renders a field value on one line.
func display(field, value string, reveal bool) string {
	switch {
	case !reveal && !public[field]:
		return "********"
	case !utf8.ValidString(value):
		return fmt.Sprintf("(binary, %d bytes)", len(value))
	}
	value = strings.TrimRight(value, "\n")
	if first, rest, multiline := strings.Cut(value, "\n"); multiline {
		return fmt.Sprintf("%s … (%d more lines)", first, strings.Count(rest, "\n")+1)
	}
	return value
}
