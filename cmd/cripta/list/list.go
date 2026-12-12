// Package list implements "cripta ls".
package list

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

// Command returns a fresh "ls" command.
func Command(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:      "ls",
		Aliases:   []string{"list"},
		Usage:     "list secrets; decrypts nothing",
		ArgsUsage: "[prefix]",
		Description: `Prints name, kind and last update. At a terminal the columns are aligned
under a header; in a pipe they are tab-separated with no header.

   cripta ls mail/
   cripta ls --kind wifi --json | jq -r '.[].name'`,
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "kind", Aliases: []string{"k"}, Usage: "only this `KIND`: token, login, ssh, wifi, secret"},
			&cli.BoolFlag{Name: "json", Usage: "print a JSON array"},
		},
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() > 1 {
				return clirun.Usagef("ls: want at most one [prefix]")
			}
			store, err := d.Store(cmd)
			if err != nil {
				return err
			}
			all, err := store.List()
			if err != nil {
				return err
			}
			entries := filter(all, cmd.Args().First(), cripta.Kind(cmd.String("kind")))
			switch {
			case cmd.Bool("json"):
				return writeJSON(cmd, entries)
			case d.StdoutIsTerminal():
				return writeTable(cmd, entries, len(all))
			}
			out := cmd.Root().Writer
			for _, e := range entries {
				fmt.Fprintf(out, "%s\t%s\t%s\n", e.Name, e.Kind, e.Updated.UTC().Format(time.RFC3339))
			}
			return nil
		},
	}
}

func filter(all []cripta.Entry, prefix string, kind cripta.Kind) []cripta.Entry {
	entries := make([]cripta.Entry, 0, len(all))
	for _, e := range all {
		if strings.HasPrefix(e.Name, prefix) && (kind == "" || e.Kind == kind) {
			entries = append(entries, e)
		}
	}
	return entries
}

func writeJSON(cmd *cli.Command, entries []cripta.Entry) error {
	for i := range entries {
		entries[i].Updated = entries[i].Updated.UTC().Truncate(time.Second)
	}
	enc := json.NewEncoder(cmd.Root().Writer)
	enc.SetIndent("", "  ")
	return enc.Encode(entries)
}

func writeTable(cmd *cli.Command, entries []cripta.Entry, total int) error {
	if len(entries) == 0 {
		msg := "no secrets yet; store one with `cripta set token <name>`"
		if total > 0 {
			msg = "no secrets match"
		}
		fmt.Fprintln(cmd.Root().ErrWriter, msg)
		return nil
	}
	w := tabwriter.NewWriter(cmd.Root().Writer, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tKIND\tUPDATED")
	for _, e := range entries {
		fmt.Fprintf(w, "%s\t%s\t%s\n", e.Name, e.Kind, e.Updated.Local().Format("2006-01-02 15:04"))
	}
	return w.Flush()
}
