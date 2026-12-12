package clirun

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/urfave/cli/v3"
)

// ran records which leaf ran, with what.
type ran struct {
	name  string
	args  []string
	files []string
	port  string
}

func tree(got *ran, out, errw *bytes.Buffer) *cli.Command {
	return &cli.Command{
		Name: "app", Writer: out, ErrWriter: errw, DefaultCommand: "serve",
		Commands: []*cli.Command{
			{Name: "serve", Usage: "run the server",
				Flags: []cli.Flag{&cli.StringFlag{Name: "port"}},
				Action: func(_ context.Context, cmd *cli.Command) error {
					*got = ran{name: "serve", args: cmd.Args().Slice(), port: cmd.String("port")}
					return nil
				}},
			{Name: "device", Usage: "manage devices", Commands: []*cli.Command{
				{Name: "add", Usage: "add a device",
					Flags: []cli.Flag{&cli.BoolFlag{Name: "token"}, &cli.StringSliceFlag{Name: "file"}},
					Action: func(_ context.Context, cmd *cli.Command) error {
						*got = ran{name: "device add", args: cmd.Args().Slice(), files: cmd.StringSlice("file")}
						return nil
					}},
				{Name: "fail", Action: func(context.Context, *cli.Command) error { return cli.Exit("boom", 3) }},
			}},
		},
	}
}

type result struct {
	got          ran
	code         int
	stdout, msgs string
}

func run(args ...string) result {
	var got ran
	var out, errw, msgs bytes.Buffer
	err := Run(context.Background(), tree(&got, &out, &errw), append([]string{"app"}, args...))
	code := ExitCode("app", err, &msgs)
	return result{got: got, code: code, stdout: out.String(), msgs: errw.String() + msgs.String()}
}

func TestRunLeaves(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want ran
	}{
		// Flags may follow positional arguments, and -- ends them.
		{[]string{"device", "add", "watch", "--token"}, ran{name: "device add", args: []string{"watch"}}},
		{[]string{"device", "add", "--", "--token"}, ran{name: "device add", args: []string{"--token"}}},
		// A repeatable flag takes each value whole.
		{[]string{"device", "add", "x", "--file", "a,b.txt", "--file", "c"}, ran{name: "device add", args: []string{"x"}, files: []string{"a,b.txt", "c"}}},
		// The default command, run by a leading flag.
		{[]string{"--port", "8900"}, ran{name: "serve", port: "8900"}},
		{[]string{"-port=8900"}, ran{name: "serve", port: "8900"}},
		{[]string{"serve", "--port", "8900"}, ran{name: "serve", port: "8900"}},
	} {
		r := run(tc.args...)
		if r.code != 0 {
			t.Errorf("%q: exit %d: %s", tc.args, r.code, r.msgs)
			continue
		}
		if r.got.name != tc.want.name || r.got.port != tc.want.port ||
			!slices.Equal(r.got.args, tc.want.args) || !slices.Equal(r.got.files, tc.want.files) {
			t.Errorf("%q ran %+v, want %+v", tc.args, r.got, tc.want)
		}
	}
}

func TestRunErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		msg  string
		help bool // the command's help goes to stdout
	}{
		{[]string{"device", "add", "--nope"}, 2, "app: device add: flag provided but not defined: -nope (see app device add --help)", false},
		{[]string{"serve", "--port"}, 2, "app: serve: flag needs an argument", false},
		{[]string{"nope"}, 2, `app: unknown command "nope" (see app --help)`, false},
		// The root parses flags before it looks at the name.
		{[]string{"nope", "--port", "1"}, 2, "app: flag provided but not defined: -port (see app --help)", false},
		{[]string{"device", "nope"}, 2, `app: device: unknown command "nope" (see app device --help)`, false},
		{[]string{"device"}, 2, "app: device: missing command", true},
		// Bare app doesn't start the default command.
		{nil, 2, "app: missing command", true},
		{[]string{"device", "fail"}, 3, "app: boom", false},
		{[]string{"--help"}, 0, "", true},
		{[]string{"-h"}, 0, "", true},
		{[]string{"device", "add", "--help"}, 0, "", true},
	} {
		r := run(tc.args...)
		if r.code != tc.code {
			t.Errorf("%q: exit %d, want %d (%s)", tc.args, r.code, tc.code, r.msgs)
		}
		if strings.TrimSpace(r.msgs) != tc.msg && !(tc.msg != "" && strings.HasPrefix(strings.TrimSpace(r.msgs), tc.msg)) {
			t.Errorf("%q: stderr %q, want %q", tc.args, r.msgs, tc.msg)
		}
		if tc.help != strings.Contains(r.stdout, "USAGE:") {
			t.Errorf("%q: help on stdout = %v, want %v:\n%s", tc.args, !tc.help, tc.help, r.stdout)
		}
		if r.got.name != "" {
			t.Errorf("%q ran %q", tc.args, r.got.name)
		}
	}
}
