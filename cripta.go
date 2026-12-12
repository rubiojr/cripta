// Package cripta stores secrets sealed by systemd-creds: service tokens,
// logins, SSH keys, Wi-Fi keys and anything else worth keeping out of
// plain files.
//
// Each secret is one encrypted systemd credential, bound to the host key,
// the TPM2 and the calling user. A TPM2 is mandatory: cripta never falls
// back to weaker keys. It needs systemd 256 or later and no setup:
//
//	store, err := cripta.Open()
//	if err != nil {
//		return err
//	}
//	if err := store.Set(ctx, "github/token", cripta.Token("ghp_…")); err != nil {
//		return err
//	}
//	secret, err := store.Get(ctx, "github/token")
//	if err != nil {
//		return err
//	}
//	use(secret.Value())
//
// A Store is safe for concurrent use, also across processes.
package cripta

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"code.rbel.co/rubiojr/cripta/internal/creds"
)

var (
	// ErrNotFound means no secret has that name.
	ErrNotFound = errors.New("secret not found")
	// ErrInvalid means a name, kind, field name or environment mapping is
	// not acceptable.
	ErrInvalid = errors.New("invalid argument")
	// ErrUnavailable means systemd's credential service could not be
	// reached: systemd is older than 256, or systemd-creds.socket is off.
	ErrUnavailable = creds.ErrUnavailable
	// ErrNoTPM2 means the host cannot seal with a TPM2, or a stored
	// secret was not sealed with one.
	ErrNoTPM2 = creds.ErrNoTPM2
	// ErrCorrupt means a stored secret is malformed, was renamed or
	// altered, or was sealed by another user, host or TPM.
	ErrCorrupt = creds.ErrCorrupt
	// ErrTooLarge means a secret exceeds systemd's 1 MiB credential limit.
	ErrTooLarge = creds.ErrTooLarge
)

// fileExt ends every secret's file name.
const fileExt = ".cred"

// maxFileSize bounds what is read from a secret's file: the largest
// credential, Base64 encoded, with room to spare.
const maxFileSize = 2 * creds.MaxPlaintext

// Store is a directory of sealed secrets.
type Store struct {
	dir    string
	client *creds.Client
}

// Option configures Open.
type Option func(*Store)

// WithDir sets the store directory. The default is $CRIPTA_DIR, or
// $XDG_DATA_HOME/cripta, or ~/.local/share/cripta.
func WithDir(dir string) Option { return func(s *Store) { s.dir = dir } }

// WithSocket sets the varlink socket of the credential service. The
// default is /run/systemd/io.systemd.Credentials.
func WithSocket(path string) Option { return func(s *Store) { s.client.Socket = path } }

// Open returns the user's store. It touches neither the disk nor the
// TPM: the directory is created by the first Set, and problems with the
// host show up on first use. Check reports them all at once.
func Open(opts ...Option) (*Store, error) {
	s := &Store{client: &creds.Client{}}
	for _, opt := range opts {
		opt(s)
	}
	if s.dir == "" {
		dir, err := defaultDir()
		if err != nil {
			return nil, err
		}
		s.dir = dir
	}
	abs, err := filepath.Abs(s.dir)
	if err != nil {
		return nil, fmt.Errorf("store directory: %w", err)
	}
	s.dir = abs
	return s, nil
}

func defaultDir() (string, error) {
	if dir := os.Getenv("CRIPTA_DIR"); dir != "" {
		return dir, nil
	}
	if dir := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "cripta"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot locate the store, set CRIPTA_DIR: %w", err)
	}
	return filepath.Join(home, ".local", "share", "cripta"), nil
}

// Dir returns the store directory.
func (s *Store) Dir() string { return s.dir }

// Entry describes a stored secret without decrypting it.
type Entry struct {
	Name    string    `json:"name"`
	Kind    Kind      `json:"kind"`
	Updated time.Time `json:"updated"`
}

// Set seals secret and stores it under name, replacing any secret already
// there. Names are slash-separated paths such as "github/token".
func (s *Store) Set(ctx context.Context, name string, secret Secret) error {
	if err := validateName(name); err != nil {
		return err
	}
	if err := secret.Validate(); err != nil {
		return err
	}
	plaintext, err := seal(name, secret)
	if err != nil {
		return fmt.Errorf("set %s: %w", name, err)
	}
	file := fileName(name, secret.Kind)
	blob, err := s.client.Encrypt(ctx, path.Base(file), plaintext)
	if err != nil {
		return fmt.Errorf("set %s: %w", name, err)
	}
	if err := s.write(name, file, blob); err != nil {
		return fmt.Errorf("set %s: %w", name, err)
	}
	return nil
}

// Get unseals the secret stored under name.
func (s *Store) Get(ctx context.Context, name string) (Secret, error) {
	if err := validateName(name); err != nil {
		return Secret{}, err
	}
	root, err := s.root(false)
	if err != nil {
		return Secret{}, notFound(name, err)
	}
	defer root.Close()
	kind, blob, err := load(root, name)
	if err != nil {
		return Secret{}, err
	}
	plaintext, err := s.client.Decrypt(ctx, path.Base(fileName(name, kind)), blob)
	if err != nil {
		return Secret{}, fmt.Errorf("get %s: %w", name, err)
	}
	secret, err := unseal(plaintext, name, kind)
	if err != nil {
		return Secret{}, fmt.Errorf("get %s: %w", name, err)
	}
	return secret, nil
}

// load reads the credential stored under name. A writer changing the
// secret's kind removes the file of the old kind, so the lookup and the
// read happen under the store's lock, shared with other readers. Where
// the lock cannot be taken, a file that vanishes between being found and
// being read is looked up once more.
func load(root *os.Root, name string) (Kind, string, error) {
	defer rlock(root)()
	for attempt := 0; ; attempt++ {
		found, err := find(root, name)
		if err != nil {
			return "", "", fmt.Errorf("get %s: %w", name, err)
		}
		if len(found) == 0 {
			return "", "", notFound(name, nil)
		}
		kind := found[0].Kind
		blob, err := readBlob(root, fileName(name, kind))
		if errors.Is(err, fs.ErrNotExist) && attempt == 0 {
			continue
		}
		if err != nil {
			return "", "", fmt.Errorf("get %s: %w", name, err)
		}
		return kind, blob, nil
	}
}

// Stat describes the secret stored under name without decrypting it.
func (s *Store) Stat(name string) (Entry, error) {
	if err := validateName(name); err != nil {
		return Entry{}, err
	}
	root, err := s.root(false)
	if err != nil {
		return Entry{}, notFound(name, err)
	}
	defer root.Close()
	found, err := find(root, name)
	if err != nil {
		return Entry{}, fmt.Errorf("stat %s: %w", name, err)
	}
	if len(found) == 0 {
		return Entry{}, notFound(name, nil)
	}
	return found[0], nil
}

// List returns every stored secret, sorted by name. It decrypts nothing,
// so it is fast and works without the TPM.
func (s *Store) List() ([]Entry, error) {
	root, err := s.root(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	defer root.Close()

	latest := map[string]Entry{}
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry, ok := statFile(p, d); ok {
			if prev, dup := latest[entry.Name]; !dup || entry.Updated.After(prev.Updated) {
				latest[entry.Name] = entry
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	entries := make([]Entry, 0, len(latest))
	for _, e := range latest {
		entries = append(entries, e)
	}
	slices.SortFunc(entries, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

// Delete removes the secret stored under name.
func (s *Store) Delete(name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	root, err := s.root(false)
	if err != nil {
		return notFound(name, err)
	}
	defer root.Close()
	unlock, err := lock(root)
	if err != nil {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	defer unlock()
	found, err := find(root, name)
	if err != nil {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	if len(found) == 0 {
		return notFound(name, nil)
	}
	for _, entry := range found {
		if err := root.Remove(fileName(name, entry.Kind)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("delete %s: %w", name, err)
		}
	}
	// Drop directories the secret leaves empty. Remove fails on the first
	// one still in use, which ends the climb.
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		if root.Remove(dir) != nil {
			break
		}
	}
	return nil
}

func notFound(name string, cause error) error {
	if cause != nil && !errors.Is(cause, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", name, cause)
	}
	return fmt.Errorf("%w: %s", ErrNotFound, name)
}

// root opens the store directory. All file access goes through it, so a
// symlink planted in the store cannot lead outside.
func (s *Store) root(create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return nil, err
		}
	}
	return os.OpenRoot(s.dir)
}

// write stores blob as file, then drops what it replaces.
func (s *Store) write(name, file, blob string) error {
	root, err := s.root(true)
	if err != nil {
		return err
	}
	defer root.Close()
	unlock, err := lock(root)
	if err != nil {
		return err
	}
	defer unlock()
	if err := putFile(root, file, blob+"\n"); err != nil {
		return err
	}
	// The same name may have been stored as another kind before.
	found, err := find(root, name)
	if err != nil {
		return err
	}
	for _, entry := range found {
		if old := fileName(name, entry.Kind); old != file {
			_ = root.Remove(old)
		}
	}
	return nil
}

// putFile writes content to file atomically: readers see the old file or
// the new one, never part of either.
func putFile(root *os.Root, file, content string) error {
	dir := path.Dir(file)
	if err := root.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, tmpName, err := createTemp(root, dir)
	if err != nil {
		return err
	}
	_, err = io.WriteString(tmp, content)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmpName, file)
	}
	if err != nil {
		_ = root.Remove(tmpName)
	}
	return err
}

// lockFile serializes writers. Its name starts with a dot, so it is never
// taken for a secret.
const lockFile = ".lock"

// lock takes the store's write lock, across goroutines and processes.
// Without it, two writers storing one name as different kinds could each
// remove the other's file, and a delete could prune a directory a write
// is about to use. Readers need no lock: files appear by rename.
func lock(root *os.Root) (unlock func(), err error) {
	f, err := root.OpenFile(lockFile, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("locking the store: %w", err)
	}
	return func() { f.Close() }, nil // closing releases the lock
}

// rlock takes the store's lock shared, so no writer is mid-change. It is
// best effort: a store that was never written to has no lock file, and a
// read must not create one.
func rlock(root *os.Root) (unlock func()) {
	f, err := root.OpenFile(lockFile, os.O_RDONLY, 0)
	if err != nil {
		return func() {}
	}
	for syscall.Flock(int(f.Fd()), syscall.LOCK_SH) == syscall.EINTR {
	}
	return func() { f.Close() }
}

// createTemp makes a private file in dir whose name can never be mistaken
// for a secret. It returns the file and its path relative to root.
func createTemp(root *os.Root, dir string) (*os.File, string, error) {
	for range 100 {
		name := path.Join(dir, fmt.Sprintf(".tmp-%d-%d", os.Getpid(), time.Now().UnixNano()))
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, name, err
	}
	return nil, "", errors.New("cannot create a temporary file")
}

// find returns the files holding name, newest first. There is more than
// one only if a Set that changed the kind was interrupted.
func find(root *os.Root, name string) ([]Entry, error) {
	dir, err := root.Open(path.Dir(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	list, err := dir.ReadDir(-1)
	if err != nil {
		// A file where a directory was expected: nothing is stored there.
		return nil, nil
	}
	var found []Entry
	for _, d := range list {
		if entry, ok := statFile(path.Join(path.Dir(name), d.Name()), d); ok && entry.Name == name {
			found = append(found, entry)
		}
	}
	slices.SortFunc(found, func(a, b Entry) int { return b.Updated.Compare(a.Updated) })
	return found, nil
}

// statFile describes the secret held by the regular file at p, if it is
// one. Directories, symlinks and stray files are not.
func statFile(p string, d fs.DirEntry) (Entry, bool) {
	entry, ok := parseFile(p)
	if !ok || !d.Type().IsRegular() {
		return Entry{}, false
	}
	info, err := d.Info()
	if err != nil {
		return Entry{}, false // removed meanwhile
	}
	entry.Updated = info.ModTime()
	return entry, true
}

func readBlob(root *os.Root, file string) (string, error) {
	f, err := root.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxFileSize {
		return "", fmt.Errorf("%w: file is too large to be a credential", ErrCorrupt)
	}
	// systemd-creds wraps its Base64 output; accept that too.
	return strings.Join(strings.Fields(string(raw)), ""), nil
}
