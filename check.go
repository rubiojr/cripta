package cripta

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"code.rbel.co/rubiojr/cripta/internal/creds"
)

// Status is the outcome of one Check.
type Status int

const (
	OK   Status = iota // works
	Warn               // works, but worth a look
	Fail               // cripta cannot work until this is fixed
)

func (s Status) String() string {
	switch s {
	case OK:
		return "ok"
	case Warn:
		return "warn"
	}
	return "fail"
}

// Check is one finding about the host or the store.
type Check struct {
	Name   string // short identifier: "service", "seal" or "store"
	Status Status
	Detail string // what was found
	Hint   string // how to fix it, when Status is not OK
}

// Check examines everything cripta depends on: systemd's credential
// service, a real seal and unseal round trip through the TPM2, and the
// store directory. It stores nothing.
func (s *Store) Check(ctx context.Context) []Check {
	return []Check{s.checkService(ctx), s.checkSeal(ctx), s.checkStore()}
}

func (s *Store) checkService(ctx context.Context) Check {
	c := Check{Name: "service", Detail: "systemd credential service reachable"}
	if err := s.client.Ping(ctx); err != nil {
		c.Status = Fail
		c.Detail = err.Error()
		c.Hint = "cripta needs systemd 256 or later with systemd-creds.socket active: " +
			"`sudo systemctl enable --now systemd-creds.socket`"
	}
	return c
}

func (s *Store) checkSeal(ctx context.Context) Check {
	c := Check{Name: "seal"}
	probe := make([]byte, 32)
	_, _ = rand.Read(probe)
	const name = "cripta-doctor.probe.cred"
	blob, err := s.client.Encrypt(ctx, name, probe)
	if err == nil {
		var got []byte
		if got, err = s.client.Decrypt(ctx, name, blob); err == nil && !bytes.Equal(got, probe) {
			err = errors.New("round trip returned different data")
		}
	}
	if err != nil {
		c.Status = Fail
		c.Detail = err.Error()
		switch {
		case errors.Is(err, ErrNoTPM2):
			c.Hint = "cripta only seals with a TPM2 and will not fall back to the host key alone. " +
				"Enable the TPM (fTPM/PTT) in the firmware setup, or add a virtual TPM to the VM; " +
				"`systemd-analyze has-tpm2` shows what is missing"
		case errors.Is(err, ErrUnavailable):
			c.Hint = "see the service check"
		default:
			c.Hint = "`journalctl -b -u 'systemd-creds@*'` has the service's side of the story"
		}
		return c
	}
	c.Detail = "sealed and unsealed a probe with " + creds.Describe(blob)
	return c
}

func (s *Store) checkStore() Check {
	c := Check{Name: "store"}
	info, err := os.Stat(s.dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		c.Detail = s.dir + " (created on first use)"
	case err != nil:
		c.Status = Fail
		c.Detail = err.Error()
	case !info.IsDir():
		c.Status = Fail
		c.Detail = s.dir + " is not a directory"
		c.Hint = "move it away or point CRIPTA_DIR somewhere else"
	case info.Mode().Perm()&0o077 != 0:
		c.Status = Warn
		c.Detail = fmt.Sprintf("%s is accessible to other users (mode %04o)", s.dir, info.Mode().Perm())
		c.Hint = "secrets stay encrypted, but their names are visible: `chmod 700 " + s.dir + "`"
	default:
		entries, err := s.List()
		if err != nil {
			c.Status = Fail
			c.Detail = err.Error()
			break
		}
		c.Detail = fmt.Sprintf("%s (%d secrets)", s.dir, len(entries))
	}
	return c
}
