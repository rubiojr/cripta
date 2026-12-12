// Package doctor implements "cripta doctor".
package doctor

import (
	"context"
	"fmt"

	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
)

// Command returns a fresh "doctor" command.
func Command(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:  "doctor",
		Usage: "check that this host can seal secrets with its TPM2",
		Description: `Checks systemd's credential service, a real seal and unseal round trip
through the TPM2, and the store directory. Stores nothing. Exits 1 if
cripta cannot work here, and says what to fix.`,
		Action: func(ctx context.Context, cmd *cli.Command) error {
			store, err := d.Store(cmd)
			if err != nil {
				return err
			}
			out := cmd.Root().Writer
			failed := false
			for _, c := range store.Check(ctx) {
				fmt.Fprintf(out, "%-4s  %-7s  %s\n", c.Status, c.Name, c.Detail)
				if c.Hint != "" {
					fmt.Fprintf(out, "               fix: %s\n", c.Hint)
				}
				failed = failed || c.Status == cripta.Fail
			}
			if failed {
				return cli.Exit("this host is not ready", 1)
			}
			return nil
		},
	}
}
