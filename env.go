package cripta

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// maxEnvFile bounds what ParseEnv reads. A mapping file is a few lines.
const maxEnvFile = 1024 * 1024

var envVarRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// reference is one side of a mapping: a secret and optionally one of its
// fields, or a plain value.
type reference struct {
	name     string
	field    string
	hasField bool

	plain bool   // not a secret: value is used as it is
	value string // when plain
}

// plainHint goes with a reference that does not parse: the usual cause is
// a plain value written without quotes.
const plainHint = `a plain value goes in quotes, VAR="value"`

// parseReference reads NAME or NAME:FIELD, or a quoted plain value.
func parseReference(s string) (reference, error) {
	if value, quoted, err := unquote(s); err != nil {
		return reference{}, err
	} else if quoted {
		return reference{plain: true, value: value}, nil
	}
	name, field, hasField := strings.Cut(s, ":")
	if err := validateName(name); err != nil {
		return reference{}, fmt.Errorf("%w; %s", err, plainHint)
	}
	if hasField && !fieldRE.MatchString(field) {
		return reference{}, fmt.Errorf("%w: field name %q in %q; %s", ErrInvalid, field, s, plainHint)
	}
	return reference{name: name, field: field, hasField: hasField}, nil
}

// unquote reads a plain value: '…' or "…", with everything between the
// quotes taken as it is. There are no escapes, so a value holds a quote
// by using the other kind around it. quoted is false if s does not start
// with a quote. Errors do not repeat the value.
func unquote(s string) (value string, quoted bool, err error) {
	if s == "" || (s[0] != '"' && s[0] != '\'') {
		return "", false, nil
	}
	quote := s[:1]
	switch end := strings.Index(s[1:], quote); {
	case end < 0:
		return "", true, fmt.Errorf("%w: quoted value has no closing %s", ErrInvalid, quote)
	case end != len(s)-2:
		return "", true, fmt.Errorf("%w: quoted value has text after its closing %s; there are no escapes or trailing comments", ErrInvalid, quote)
	}
	value = s[1 : len(s)-1]
	if strings.ContainsRune(value, 0) {
		return "", true, fmt.Errorf("%w: quoted value holds a NUL byte and cannot go in the environment", ErrInvalid)
	}
	return value, true, nil
}

// Environ resolves secrets into environment entries. vars maps each
// variable to a secret name, or to one field of it as "name:field"; with
// no field, the secret's Value is used:
//
//	env, err := store.Environ(ctx, map[string]string{
//		"GITHUB_TOKEN": "github",
//		"DB_USER":      "db/prod:username",
//		"DB_PASS":      "db/prod",
//		"DB_HOST":      `"db.example.com"`,
//	})
//	cmd.Env = append(os.Environ(), env...)
//
// A value in single or double quotes is not a secret: what is between the
// quotes is passed as it is, with no escapes. That is for the settings
// that travel with the secrets, such as a URL.
//
// The result is "VAR=value" strings sorted by variable. Each secret is
// decrypted once, however many variables refer to it. Nothing is
// decrypted unless every variable and reference is well formed, and
// nothing is returned unless every secret and field exists.
func (s *Store) Environ(ctx context.Context, vars map[string]string) ([]string, error) {
	variables, refs, err := parseMapping(vars)
	if err != nil {
		return nil, err
	}

	secrets := map[string]Secret{}
	env := make([]string, len(variables))
	for i, variable := range variables {
		ref := refs[i]
		if ref.plain {
			env[i] = variable + "=" + ref.value
			continue
		}
		secret, ok := secrets[ref.name]
		if !ok {
			var err error
			if secret, err = s.Get(ctx, ref.name); err != nil {
				return nil, fmt.Errorf("%s: %w", variable, err)
			}
			secrets[ref.name] = secret
		}
		field := ref.field
		if !ref.hasField {
			field = secret.Kind.Primary()
		}
		value, ok := secret.Fields[field]
		if !ok {
			return nil, fmt.Errorf("%s: %w: %s has no field %q", variable, ErrNotFound, ref.name, field)
		}
		if strings.ContainsRune(value, 0) {
			return nil, fmt.Errorf("%s: %w: %s:%s holds a NUL byte and cannot go in the environment",
				variable, ErrInvalid, ref.name, field)
		}
		env[i] = variable + "=" + value
	}
	return env, nil
}

// parseMapping checks every variable and reference of a mapping, and
// returns them in variable order.
func parseMapping(vars map[string]string) ([]string, []reference, error) {
	variables := slices.Sorted(maps.Keys(vars))
	refs := make([]reference, len(variables))
	for i, variable := range variables {
		if !envVarRE.MatchString(variable) {
			return nil, nil, fmt.Errorf("%w: environment variable name %q", ErrInvalid, variable)
		}
		ref, err := parseReference(vars[variable])
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", variable, err)
		}
		refs[i] = ref
	}
	return variables, refs, nil
}

// ParseEnv reads a mapping for Environ, one VAR=NAME or VAR=NAME:FIELD
// per line. Blank lines and lines starting with # are skipped. A quoted
// value is a plain one, kept with its quotes for Environ to pass along:
//
//	# what ./migrate needs
//	DB_USER=db/prod:username
//	DB_PASS=db/prod
//	DB_HOST="db.example.com"
//
// The file names secrets and should hold none, so it can be kept next to
// the code that needs them. It also decides which secrets a command gets:
// read one you did not write before using it.
func ParseEnv(r io.Reader) (map[string]string, error) {
	vars := map[string]string{}
	scanner := bufio.NewScanner(io.LimitReader(r, maxEnvFile+1))
	read := 0
	for n := 1; scanner.Scan(); n++ {
		if read += len(scanner.Bytes()) + 1; read > maxEnvFile {
			return nil, fmt.Errorf("%w: mapping is larger than %d bytes", ErrInvalid, maxEnvFile)
		}
		variable, ref, err := parseEnvLine(scanner.Text())
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if variable == "" {
			continue
		}
		if _, dup := vars[variable]; dup {
			return nil, fmt.Errorf("line %d: %w: %s is set twice", n, ErrInvalid, variable)
		}
		vars[variable] = ref
	}
	if err := scanner.Err(); errors.Is(err, bufio.ErrTooLong) {
		return nil, fmt.Errorf("%w: mapping has a line too long to be VAR=NAME", ErrInvalid)
	} else if err != nil {
		return nil, err
	}
	return vars, nil
}

// parseEnvLine reads one line of a mapping file. A blank line or a
// comment yields an empty variable.
func parseEnvLine(line string) (variable, ref string, err error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", nil
	}
	variable, ref, ok := strings.Cut(line, "=")
	variable, ref = strings.TrimSpace(variable), strings.TrimSpace(ref)
	if !ok || !envVarRE.MatchString(variable) {
		return "", "", fmt.Errorf(`%w: want VAR=NAME, VAR=NAME:FIELD or VAR="value"`, ErrInvalid)
	}
	if _, err := parseReference(ref); err != nil {
		return "", "", err
	}
	return variable, ref, nil
}
