package bundle_test

import (
	"context"
	"log"
	"os"

	"filippo.io/age"

	"code.rbel.co/rubiojr/cripta"
	"code.rbel.co/rubiojr/cripta/bundle"
)

// On the old machine: pack everything for the new machine's key.
func ExampleExport() {
	store, err := cripta.Open()
	if err != nil {
		log.Fatal(err)
	}
	recipient, err := bundle.ParseRecipient("age1pq1…")
	if err != nil {
		log.Fatal(err)
	}
	out, err := os.OpenFile("secrets.age", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	defer out.Close()

	n, err := bundle.Export(context.Background(), store, out, bundle.ExportOptions{
		Recipients: []age.Recipient{recipient},
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("exported %d secrets", n)
}

// On the new machine: open the bundle and seal its secrets here.
func ExampleImport() {
	store, err := cripta.Open()
	if err != nil {
		log.Fatal(err)
	}
	keyFile, err := os.ReadFile("key.txt")
	if err != nil {
		log.Fatal(err)
	}
	identities, err := bundle.ParseIdentities(keyFile, nil)
	if err != nil {
		log.Fatal(err)
	}
	in, err := os.Open("secrets.age")
	if err != nil {
		log.Fatal(err)
	}
	defer in.Close()

	changes, err := bundle.Import(context.Background(), store, in, bundle.ImportOptions{
		Identities: identities,
	})
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range changes {
		log.Printf("%s %s", c.Action, c.Name)
	}
}

// A passphrase instead of a key.
func ExamplePassphraseRecipient() {
	recipient, err := bundle.PassphraseRecipient("correct horse battery staple")
	if err != nil {
		log.Fatal(err)
	}
	_ = bundle.ExportOptions{Recipients: []age.Recipient{recipient}}
}
