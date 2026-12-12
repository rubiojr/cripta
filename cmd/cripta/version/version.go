// Package version implements "cripta version".
package version

import (
	"context"
	"fmt"

	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

// Command returns a fresh "version" command.
func Command() *cli.Command {
	return &cli.Command{
		Name:  "version",
		Usage: "print the version",
		Action: func(_ context.Context, cmd *cli.Command) error {
			fmt.Fprintf(cmd.Root().Writer, "%s %s\n", cmd.Root().Name, clirun.Version())
			return nil
		},
	}
}
