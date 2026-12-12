package cripta_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"

	"code.rbel.co/rubiojr/cripta"
)

func Example() {
	ctx := context.Background()
	store, err := cripta.Open()
	if err != nil {
		log.Fatal(err)
	}

	if err := store.Set(ctx, "github", cripta.Token("ghp_…")); err != nil {
		log.Fatal(err)
	}

	secret, err := store.Get(ctx, "github")
	if errors.Is(err, cripta.ErrNotFound) {
		log.Fatal("run `cripta set token github` first")
	}
	if err != nil {
		log.Fatal(err)
	}
	_ = secret.Value() // the token
}

func ExampleLogin() {
	login := cripta.Login("me@example.com", "hunter2").
		With(cripta.FieldURL, "https://mail.example.com")

	fmt.Println(login.Field(cripta.FieldUsername))
	fmt.Println(login.Value())
	fmt.Println(login) // values never print
	// Output:
	// me@example.com
	// hunter2
	// cripta.Secret{login: password, url, username}
}

// Run a command with secrets in its environment and nowhere else.
func ExampleStore_Environ() {
	ctx := context.Background()
	store, err := cripta.Open()
	if err != nil {
		log.Fatal(err)
	}
	env, err := store.Environ(ctx, map[string]string{
		"GITHUB_TOKEN": "github",
		"DB_USER":      "db/prod:username",
		"DB_PASS":      "db/prod",
	})
	if err != nil {
		log.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "./migrate")
	cmd.Env = append(os.Environ(), env...)
	if err := cmd.Run(); err != nil {
		log.Fatal(err)
	}
}

func ExampleParseEnv() {
	vars, err := cripta.ParseEnv(strings.NewReader(`
# what ./migrate needs
DB_USER=db/prod:username
DB_PASS=db/prod
`))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(vars["DB_USER"])
	fmt.Println(vars["DB_PASS"])
	// Output:
	// db/prod:username
	// db/prod
}

func ExampleStore_Check() {
	store, err := cripta.Open()
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range store.Check(context.Background()) {
		if c.Status == cripta.Fail {
			log.Printf("%s: %s (%s)", c.Name, c.Detail, c.Hint)
		}
	}
}
