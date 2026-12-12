// Command cripta manages secrets sealed with systemd-creds and the TPM2.
package main

import (
	"github.com/urfave/cli/v3"

	"github.com/rubiojr/cripta/cmd/cripta/doctor"
	execcmd "github.com/rubiojr/cripta/cmd/cripta/exec"
	"github.com/rubiojr/cripta/cmd/cripta/get"
	"github.com/rubiojr/cripta/cmd/cripta/list"
	"github.com/rubiojr/cripta/cmd/cripta/remove"
	"github.com/rubiojr/cripta/cmd/cripta/set"
	"github.com/rubiojr/cripta/cmd/cripta/transfer"
	"github.com/rubiojr/cripta/cmd/cripta/util"
	"github.com/rubiojr/cripta/cmd/cripta/version"
	"github.com/rubiojr/cripta/internal/clirun"
)

func main() { clirun.Execute(root(util.SystemDeps())) }

// root is also what tests run.
func root(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:  "cripta",
		Usage: "secrets sealed with systemd-creds and the TPM2",
		Description: `Tokens, logins, SSH keys and Wi-Fi keys, each stored as one encrypted
systemd credential bound to this machine's TPM2 and to your user. There
is nothing to set up:

   cripta set token github        # paste the token at the prompt
   cripta get github              # prints it
   cripta ls

Run "cripta doctor" if something does not work.`,
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:  "dir",
				Usage: "store `DIR` (env CRIPTA_DIR, default ~/.local/share/cripta)",
			},
		},
		Commands: []*cli.Command{
			set.Command(d),
			get.Command(d),
			get.ShowCommand(d),
			list.Command(d),
			remove.Command(d),
			execcmd.Command(d),
			transfer.ExportCommand(d),
			transfer.ImportCommand(d),
			doctor.Command(d),
			version.Command(),
		},
	}
}
