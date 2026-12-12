package cripta_test

import (
	"context"
	"errors"
	"fmt"
	"log"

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
