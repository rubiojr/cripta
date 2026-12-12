// Package credstest is a stand-in for systemd's io.systemd.Credentials
// varlink service, so tests run on machines without a TPM. It does no real
// cryptography: a "credential" is a header plus the name and the data.
package credstest

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"

	"code.rbel.co/rubiojr/cripta/internal/creds"
)

// Server is a fake credential service listening on Socket.
type Server struct {
	Socket string

	mu         sync.Mutex
	header     creds.Header
	encryptErr string
	decryptErr string
	errParams  map[string]any
	calls      map[string]int
	lastParams map[string]any
}

// Start runs a server until the test ends. It seals with host key + TPM2
// in user scope, like a healthy host does.
func Start(t testing.TB) *Server {
	t.Helper()
	s := &Server{
		Socket: filepath.Join(t.TempDir(), "creds.sock"),
		header: creds.HeaderHostTPM2ScopedPinnedSRK,
		calls:  map[string]int{},
	}
	ln, err := net.Listen("unix", s.Socket)
	if err != nil {
		t.Fatalf("credstest: listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

// SealWith makes Encrypt produce credentials with header h, for example
// creds.HeaderHostScoped to act like a host without a TPM.
func (s *Server) SealWith(h creds.Header) { s.set(func() { s.header = h }) }

// FailEncrypt makes Encrypt reply with the varlink error name. Empty
// restores normal behavior.
func (s *Server) FailEncrypt(name string) { s.set(func() { s.encryptErr = name }) }

// FailDecrypt makes Decrypt reply with the varlink error name.
func (s *Server) FailDecrypt(name string) {
	s.set(func() { s.decryptErr, s.errParams = name, map[string]any{} })
}

// FailDecryptErrno makes Decrypt reply with io.systemd.System carrying
// errnoName, such as "EBADMSG".
func (s *Server) FailDecryptErrno(errnoName string) {
	s.set(func() {
		s.decryptErr = "io.systemd.System"
		s.errParams = map[string]any{"origin": "linux", "errnoName": errnoName, "errno": 1}
	})
}

// Calls reports how many times method ("Encrypt" or "Decrypt") was called.
func (s *Server) Calls(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[method]
}

// LastParams returns the parameters of the most recent call.
func (s *Server) LastParams() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastParams
}

func (s *Server) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// Blob builds a credential as the server would, sealed with header h.
func Blob(h creds.Header, name string, data []byte) string {
	body, _ := json.Marshal(sealed{Name: name, Data: data})
	return base64.StdEncoding.EncodeToString(append(h[:], body...))
}

type sealed struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

type request struct {
	Method     string         `json:"method"`
	Parameters map[string]any `json:"parameters"`
}

type reply struct {
	Error      string         `json:"error,omitempty"`
	Parameters map[string]any `json:"parameters"`
}

func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		raw, err := r.ReadBytes(0)
		if err != nil {
			return
		}
		var req request
		if err := json.Unmarshal(raw[:len(raw)-1], &req); err != nil {
			return
		}
		out, _ := json.Marshal(s.handle(req))
		if _, err := conn.Write(append(out, 0)); err != nil {
			return
		}
	}
}

func fail(name string) reply { return reply{Error: name, Parameters: map[string]any{}} }

func (s *Server) handle(req request) reply {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastParams = req.Parameters
	switch req.Method {
	case "io.systemd.Credentials.Encrypt":
		s.calls["Encrypt"]++
		return s.encrypt(req.Parameters)
	case "io.systemd.Credentials.Decrypt":
		s.calls["Decrypt"]++
		return s.decrypt(req.Parameters)
	}
	return fail("org.varlink.service.MethodNotFound")
}

func (s *Server) encrypt(p map[string]any) reply {
	if scope, _ := p["scope"].(string); scope != "user" {
		// The real service seals for the system unless asked otherwise.
		return reply{Parameters: map[string]any{"blob": Blob(creds.HeaderHost, "", nil)}}
	}
	if _, ok := p["withKey"]; ok {
		// An explicit key type overrides the scope in the real service.
		return reply{Parameters: map[string]any{"blob": Blob(creds.HeaderHost, "", nil)}}
	}
	if s.encryptErr != "" {
		return fail(s.encryptErr)
	}
	name, _ := p["name"].(string)
	b64, _ := p["data"].(string)
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return reply{
			Error:      "org.varlink.service.InvalidParameter",
			Parameters: map[string]any{"parameter": "data"},
		}
	}
	return reply{Parameters: map[string]any{"blob": Blob(s.header, name, data)}}
}

func (s *Server) decrypt(p map[string]any) reply {
	if s.decryptErr != "" {
		return reply{Error: s.decryptErr, Parameters: s.errParams}
	}
	name, _ := p["name"].(string)
	blob, _ := p["blob"].(string)
	got, err := open(blob)
	if err != nil {
		return fail("io.systemd.Credentials.BadFormat")
	}
	if got.Name != name {
		return fail("io.systemd.Credentials.NameMismatch")
	}
	return reply{Parameters: map[string]any{"data": base64.StdEncoding.EncodeToString(got.Data)}}
}

func open(blob string) (sealed, error) {
	var out sealed
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return out, err
	}
	if len(raw) < creds.HeaderSize {
		return out, errors.New("short")
	}
	return out, json.Unmarshal(raw[creds.HeaderSize:], &out)
}
