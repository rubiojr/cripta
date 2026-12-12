// Package remove implements "cripta rm".
package remove

import (
	"context"
	"fmt"

	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

// Command returns a fresh "rm" command.
func Command(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:      "rm",
		Aliases:   []string{"remove"},
		Usage:     "delete secrets, for good",
		ArgsUsage: "<name>...",
		Description: `There is no undo and no confirmation. Exits 3 if a name does not exist;
the names before it are still deleted.`,
		Action: func(_ context.Context, cmd *cli.Command) error {
			if !cmd.Args().Present() {
				return clirun.Usagef("rm: want at least one <name>")
			}
			names := cmd.Args().Slice()
			for _, name := range names {
				if _, err := util.Name(name); err != nil {
					return err
				}
			}
			store, err := d.Store(cmd)
			if err != nil {
				return err
			}
			for _, name := range names {
				if err := store.Delete(name); err != nil {
					return util.Fail(err)
				}
				fmt.Fprintf(cmd.Root().ErrWriter, "deleted %s\n", name)
			}
			return nil
		},
	}
}
