// Package set implements "cripta set", one subcommand per kind of secret.
package set

import (
	"context"
	"errors"
	"io/fs"
	"strings"

	"github.com/urfave/cli/v3"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/cmd/cripta/util"
	"code.rbel.co/rubiojr/cripta/internal/clirun"
)

const inputHelp = `The secret is read from stdin when piped, or asked for at the terminal
without echo. It is never taken from the command line, where the process
list and the shell history would keep it. A trailing newline is dropped;
use --file to store input byte for byte.

--field adds extra fields such as a URL or an account id. Their values do
go through the command line, so keep secrets out of them.`

// Command returns a fresh "set" tree.
func Command(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:  "set",
		Usage: "store a secret, replacing any with the same name",
		Commands: []*cli.Command{
			token(d), login(d), ssh(d), wifi(d), secret(d),
		},
	}
}

func token(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:        "token",
		Usage:       "store a service or API token",
		ArgsUsage:   "<name>",
		Description: inputHelp + "\n\n   gh auth token | cripta set token github",
		Flags:       []cli.Flag{util.FileFlag(), util.FieldFlag()},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			name, err := util.OneName(cmd)
			if err != nil {
				return err
			}
			value, err := d.ReadSecret(cmd, "Token")
			if err != nil {
				return err
			}
			return d.Save(ctx, cmd, name, cripta.Token(value))
		},
	}
}

func login(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:        "login",
		Usage:       "store a username and password",
		ArgsUsage:   "<name>",
		Description: inputHelp + "\n\n   cripta set login mail/work --username me@example.com",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "username", Aliases: []string{"u"}, Usage: "account `NAME`; asked for at a terminal if omitted"},
			&cli.StringFlag{Name: "url", Usage: "`URL` the login is for"},
			util.FileFlag(), util.FieldFlag(),
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			name, err := util.OneName(cmd)
			if err != nil {
				return err
			}
			username, err := d.Ask(cmd, cmd.String("username"), "Username", "username")
			if err != nil {
				return err
			}
			password, err := d.ReadSecret(cmd, "Password")
			if err != nil {
				return err
			}
			s := cripta.Login(username, password)
			if url := cmd.String("url"); url != "" {
				s = s.With(cripta.FieldURL, url)
			}
			return d.Save(ctx, cmd, name, s)
		},
	}
}

func ssh(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:      "ssh",
		Usage:     "store an SSH key pair",
		ArgsUsage: "<name> <private-key-file>",
		Description: `The public key is read from <private-key-file>.pub when it exists.

   cripta set ssh laptop ~/.ssh/id_ed25519
   cripta get laptop | ssh-add -`,
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "public", Usage: "public key `FILE` (default: <private-key-file>.pub, if there)"},
			&cli.BoolFlag{Name: "passphrase", Usage: "also store the key's passphrase, read from stdin or asked for"},
			util.FieldFlag(),
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() != 2 {
				return clirun.Usagef("set ssh: want <name> <private-key-file>")
			}
			name, err := util.Name(cmd.Args().First())
			if err != nil {
				return err
			}
			keyFile := cmd.Args().Get(1)
			private, err := util.ReadFile(keyFile)
			if err != nil {
				return err
			}
			if !strings.Contains(private, "PRIVATE KEY") {
				return clirun.Usagef("set ssh: %s does not look like a private key", keyFile)
			}
			public, err := publicKey(cmd.String("public"), keyFile)
			if err != nil {
				return err
			}
			s := cripta.SSHKey(private, public)
			if cmd.Bool("passphrase") {
				passphrase, err := d.ReadSecret(cmd, "Passphrase")
				if err != nil {
					return err
				}
				s = s.With(cripta.FieldPassphrase, passphrase)
			}
			return d.Save(ctx, cmd, name, s)
		},
	}
}

// publicKey reads the public half: the named file, or keyFile.pub if it
// is there.
func publicKey(file, keyFile string) (string, error) {
	if file != "" {
		pub, err := util.ReadFile(file)
		return strings.TrimSpace(pub), err
	}
	pub, err := util.ReadFile(keyFile + ".pub")
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(pub), err
}

func wifi(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:        "wifi",
		Usage:       "store a Wi-Fi network key",
		ArgsUsage:   "<name>",
		Description: inputHelp + "\n\n   cripta set wifi home --ssid MyNetwork",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "ssid", Usage: "network `NAME`; asked for at a terminal if omitted"},
			util.FileFlag(), util.FieldFlag(),
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			name, err := util.OneName(cmd)
			if err != nil {
				return err
			}
			ssid, err := d.Ask(cmd, cmd.String("ssid"), "SSID", "ssid")
			if err != nil {
				return err
			}
			psk, err := d.ReadSecret(cmd, "Key")
			if err != nil {
				return err
			}
			return d.Save(ctx, cmd, name, cripta.WiFi(ssid, psk))
		},
	}
}

func secret(d *util.Deps) *cli.Command {
	return &cli.Command{
		Name:        "secret",
		Usage:       "store anything else",
		ArgsUsage:   "<name>",
		Description: inputHelp + "\n\n   cripta set secret backup/keyfile --file luks.key",
		Flags:       []cli.Flag{util.FileFlag(), util.FieldFlag()},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			name, err := util.OneName(cmd)
			if err != nil {
				return err
			}
			value, err := d.ReadSecret(cmd, "Secret")
			if err != nil {
				return err
			}
			return d.Save(ctx, cmd, name, cripta.Generic(value))
		},
	}
}
