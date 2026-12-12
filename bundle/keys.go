package bundle

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"

	"code.rbel.co/rubiojr/cripta"
)

// maxKeyFile bounds key and recipient files.
const maxKeyFile = 1 << 20

// scryptWorkFactor is the cost of passphrase bundles: age's default,
// about a second per attempt.
var scryptWorkFactor = 18

// ParseRecipient reads a public key a bundle can be encrypted to: an age
// recipient ("age1pq1…", or the older "age1…") or an SSH public key
// ("ssh-ed25519 AAAA…" or "ssh-rsa AAAA…").
//
// Only "age1pq1…" keys, which current age-keygen makes by default,
// are post-quantum. A bundle for an "age1…" or SSH key could be opened by
// someone who records it now and gets a quantum computer later, so prefer
// a post-quantum key or a passphrase for bundles that are kept around.
// age refuses to mix the two sorts in one bundle.
func ParseRecipient(s string) (age.Recipient, error) {
	s = strings.TrimSpace(s)
	var (
		r   age.Recipient
		err error
	)
	switch {
	case strings.HasPrefix(s, "age1pq1"):
		r, err = age.ParseHybridRecipient(s)
	case strings.HasPrefix(s, "age1"):
		//lint:ignore SA1019 classic keys stay accepted; the docs say what they lack
		r, err = age.ParseX25519Recipient(s)
	case strings.HasPrefix(s, "ssh-"):
		//lint:ignore SA1019 SSH keys stay accepted; the docs say what they lack
		r, err = agessh.ParseRecipient(s)
	case strings.HasPrefix(s, "AGE-SECRET-KEY-"), strings.Contains(s, "PRIVATE KEY"):
		return nil, fmt.Errorf("%w: that is a private key; a recipient is the public half", cripta.ErrInvalid)
	default:
		return nil, fmt.Errorf("%w: recipient is not an age (age1…) or SSH (ssh-ed25519, ssh-rsa) public key", cripta.ErrInvalid)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: recipient: %v", cripta.ErrInvalid, err)
	}
	return r, nil
}

// ParseRecipients reads recipients from a file, one per line as
// ParseRecipient takes them, skipping blank lines and # comments. An SSH
// ".pub" file and an authorized_keys file both qualify.
func ParseRecipients(r io.Reader) ([]age.Recipient, error) {
	var recipients []age.Recipient
	scanner := bufio.NewScanner(io.LimitReader(r, maxKeyFile))
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		recipient, err := ParseRecipient(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		recipients = append(recipients, recipient)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(recipients) == 0 {
		return nil, fmt.Errorf("%w: no recipients found", cripta.ErrInvalid)
	}
	return recipients, nil
}

// ParseIdentities reads the private keys that open a bundle from the
// content of a key file: an age identity file ("AGE-SECRET-KEY-1…" lines)
// or an SSH private key.
//
// passphrase is asked for only if the SSH key is encrypted, and only once
// the key is actually needed. It may be nil, in which case such a key
// fails to open anything.
func ParseIdentities(keyFile []byte, passphrase func() ([]byte, error)) ([]age.Identity, error) {
	if len(keyFile) > maxKeyFile {
		return nil, fmt.Errorf("%w: key file is too large", cripta.ErrInvalid)
	}
	if !bytes.Contains(keyFile, []byte("PRIVATE KEY-----")) {
		ids, err := age.ParseIdentities(bytes.NewReader(keyFile))
		if err != nil {
			return nil, fmt.Errorf("%w: identity file: %v", cripta.ErrInvalid, err)
		}
		return ids, nil
	}
	id, err := agessh.ParseIdentity(keyFile)
	if missing, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		if missing.PublicKey == nil {
			return nil, fmt.Errorf("%w: encrypted SSH key in a legacy format; convert it with `ssh-keygen -p -f <key>`", cripta.ErrInvalid)
		}
		if passphrase == nil {
			passphrase = func() ([]byte, error) {
				return nil, errors.New("the SSH key is passphrase-protected")
			}
		}
		id, err = agessh.NewEncryptedSSHIdentity(missing.PublicKey, keyFile, passphrase)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: SSH key: %v", cripta.ErrInvalid, err)
	}
	return []age.Identity{id}, nil
}

// PassphraseRecipient encrypts a bundle with a passphrase instead of a
// key. It cannot be combined with other recipients.
func PassphraseRecipient(passphrase string) (age.Recipient, error) {
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, fmt.Errorf("%w: passphrase: %v", cripta.ErrInvalid, err)
	}
	r.SetWorkFactor(scryptWorkFactor)
	return r, nil
}

// PassphraseIdentity opens a bundle made with PassphraseRecipient.
func PassphraseIdentity(passphrase string) (age.Identity, error) {
	id, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, fmt.Errorf("%w: passphrase: %v", cripta.ErrInvalid, err)
	}
	return id, nil
}
