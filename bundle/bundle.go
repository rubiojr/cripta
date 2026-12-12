// Package bundle moves secrets between machines.
//
// A cripta secret is sealed by one machine's TPM2 and cannot be copied to
// another. Export decrypts secrets and packs them into a single file
// encrypted with age (https://age-encryption.org); Import opens it on the
// other side and seals each secret with that machine's TPM2. The same file
// is a backup that outlives the TPM.
//
//	recipient, err := bundle.ParseRecipient("age1…")
//	n, err := bundle.Export(ctx, store, w, bundle.ExportOptions{
//		Recipients: []age.Recipient{recipient},
//	})
//
//	identities, err := bundle.ParseIdentities(keyFile, nil)
//	changes, err := bundle.Import(ctx, store, r, bundle.ImportOptions{
//		Identities: identities,
//	})
//
// A bundle is only as safe as its key or passphrase: whoever has both the
// file and the key has every secret in it, on any machine.
package bundle

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"code.rbel.co/rubiojr/cripta"
)

const (
	format  = "cripta-bundle"
	version = 1
)

// maxSize bounds the plaintext Import reads, so a hostile bundle cannot
// exhaust memory.
var maxSize = 256 << 20

var (
	// ErrKey means none of the identities, or the passphrase, opens the
	// bundle.
	ErrKey = errors.New("bundle does not open with this key or passphrase")
	// ErrFormat means the data is not a bundle this version can read.
	ErrFormat = errors.New("not a cripta bundle")
)

// contents is the plaintext inside the age file.
type contents struct {
	Format  string    `json:"format"`
	Version int       `json:"version"`
	Created time.Time `json:"created"`
	Secrets []item    `json:"secrets"`
}

type item struct {
	Name   string        `json:"name"`
	Secret cripta.Secret `json:"secret"`
}

// ExportOptions says what to export, and for whom.
type ExportOptions struct {
	// Recipients can open the bundle. At least one is required. A
	// passphrase recipient cannot be combined with others.
	Recipients []age.Recipient
	// Prefix limits the export to names that start with it.
	Prefix string
	// Armor writes ASCII instead of binary, for pasting.
	Armor bool
}

// Export writes the store's secrets to w as one encrypted bundle and
// returns how many it holds. Every secret is decrypted before anything is
// written, so a failure leaves no partial bundle behind.
func Export(ctx context.Context, store *cripta.Store, w io.Writer, opts ExportOptions) (int, error) {
	if len(opts.Recipients) == 0 {
		return 0, fmt.Errorf("%w: export needs a recipient or a passphrase", cripta.ErrInvalid)
	}
	entries, err := store.List()
	if err != nil {
		return 0, err
	}
	out := contents{Format: format, Version: version, Created: time.Now().UTC().Truncate(time.Second)}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name, opts.Prefix) {
			continue
		}
		secret, err := store.Get(ctx, entry.Name)
		if err != nil {
			return 0, fmt.Errorf("export: %w", err)
		}
		out.Secrets = append(out.Secrets, item{Name: entry.Name, Secret: secret})
	}
	if len(out.Secrets) == 0 {
		if opts.Prefix != "" {
			return 0, fmt.Errorf("%w: nothing to export under %q", cripta.ErrNotFound, opts.Prefix)
		}
		return 0, fmt.Errorf("%w: nothing to export, the store is empty", cripta.ErrNotFound)
	}
	plaintext, err := json.Marshal(out)
	if err != nil {
		return 0, fmt.Errorf("export: %w", err)
	}
	if err := encrypt(w, plaintext, opts); err != nil {
		return 0, fmt.Errorf("export: %w", err)
	}
	return len(out.Secrets), nil
}

func encrypt(w io.Writer, plaintext []byte, opts ExportOptions) error {
	var armored io.WriteCloser
	if opts.Armor {
		armored = armor.NewWriter(w)
		w = armored
	}
	enc, err := age.Encrypt(w, opts.Recipients...)
	if err != nil {
		return err
	}
	if _, err := enc.Write(plaintext); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	if armored != nil {
		return armored.Close()
	}
	return nil
}

// ImportOptions says how to open a bundle and what to do with it.
type ImportOptions struct {
	// Identities are tried in turn to open the bundle.
	Identities []age.Identity
	// Overwrite replaces secrets that already exist. By default they are
	// left alone: age does not say who made a bundle, so one from an
	// unexpected source must not be able to change what is stored.
	Overwrite bool
	// DryRun reports what would happen and stores nothing.
	DryRun bool
}

// Action is what Import did, or would do, with one secret.
type Action int

const (
	Imported Action = iota // stored under a new name
	Replaced               // stored over an existing secret
	Skipped                // left out because the name is taken
)

func (a Action) String() string {
	switch a {
	case Imported:
		return "import"
	case Replaced:
		return "replace"
	}
	return "skip"
}

// Change is the outcome for one secret in a bundle.
type Change struct {
	Name   string
	Kind   cripta.Kind
	Action Action
}

// Import opens the bundle read from r and seals its secrets into store,
// in name order. Binary and armored bundles are both accepted.
//
// The whole bundle is checked before anything is stored: a bad name or
// secret anywhere in it fails the import with the store untouched. If
// storing fails part way, the changes made so far are returned with the
// error.
func Import(ctx context.Context, store *cripta.Store, r io.Reader, opts ImportOptions) ([]Change, error) {
	if len(opts.Identities) == 0 {
		return nil, fmt.Errorf("%w: import needs an identity or a passphrase", cripta.ErrInvalid)
	}
	in, err := decrypt(r, opts.Identities)
	if err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	if err := check(in); err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	changes := make([]Change, 0, len(in.Secrets))
	for _, it := range in.Secrets {
		change := Change{Name: it.Name, Kind: it.Secret.Kind}
		if change.Action, err = plan(store, it.Name, opts.Overwrite); err != nil {
			return changes, fmt.Errorf("import: %w", err)
		}
		if change.Action != Skipped && !opts.DryRun {
			if err := store.Set(ctx, it.Name, it.Secret); err != nil {
				return changes, fmt.Errorf("import: %w", err)
			}
		}
		changes = append(changes, change)
	}
	return changes, nil
}

// plan says what importing name would do to the store.
func plan(store *cripta.Store, name string, overwrite bool) (Action, error) {
	_, err := store.Stat(name)
	switch {
	case errors.Is(err, cripta.ErrNotFound):
		return Imported, nil
	case err != nil:
		return Skipped, err
	case overwrite:
		return Replaced, nil
	}
	return Skipped, nil
}

func decrypt(r io.Reader, identities []age.Identity) (*contents, error) {
	br := bufio.NewReader(r)
	if head, _ := br.Peek(len(armor.Header)); string(head) == armor.Header {
		r = armor.NewReader(br)
	} else {
		r = br
	}
	dec, err := age.Decrypt(r, identities...)
	if err != nil {
		if _, ok := errors.AsType[*age.NoIdentityMatchError](err); ok {
			return nil, ErrKey
		}
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	plaintext, err := io.ReadAll(io.LimitReader(dec, int64(maxSize)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if len(plaintext) > maxSize {
		return nil, fmt.Errorf("%w: larger than %d MiB", ErrFormat, maxSize>>20)
	}
	var in contents
	dj := json.NewDecoder(bytes.NewReader(plaintext))
	if err := dj.Decode(&in); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return &in, nil
}

// check validates everything in a bundle. Its contents are not trusted:
// with public-key recipients anybody can make one.
func check(in *contents) error {
	if in.Format != format {
		return ErrFormat
	}
	if in.Version != version {
		return fmt.Errorf("%w: version %d, this cripta reads version %d", ErrFormat, in.Version, version)
	}
	seen := make(map[string]bool, len(in.Secrets))
	for i, it := range in.Secrets {
		if !cripta.ValidName(it.Name) {
			return fmt.Errorf("%w: entry %d has an unusable name %q", ErrFormat, i+1, it.Name)
		}
		if seen[it.Name] {
			return fmt.Errorf("%w: %s appears twice", ErrFormat, it.Name)
		}
		seen[it.Name] = true
		if err := it.Secret.Validate(); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrFormat, it.Name, err)
		}
	}
	return nil
}
