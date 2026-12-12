package cripta

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	maxNameLen    = 255
	maxSegmentLen = 128
)

// segmentRE matches one path segment of a name. A segment cannot start
// with a dot, so "..", hidden files and the store's temporary files are
// all out of reach.
var segmentRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@+-]*$`)

// ValidName reports whether name can be used for a secret: one or more
// segments of letters, digits and "._@+-" separated by slashes, such as
// "github/token" or "mail/me@example.com".
func ValidName(name string) bool { return validateName(name) == nil }

func validateName(name string) error {
	bad := func(why string) error {
		return fmt.Errorf("%w: name %q: %s", ErrInvalid, name, why)
	}
	if name == "" {
		return bad("empty")
	}
	if len(name) > maxNameLen {
		return bad(fmt.Sprintf("longer than %d bytes", maxNameLen))
	}
	for seg := range strings.SplitSeq(name, "/") {
		switch {
		case seg == "":
			return bad("empty path segment")
		case len(seg) > maxSegmentLen:
			return bad(fmt.Sprintf("segment longer than %d bytes", maxSegmentLen))
		case !segmentRE.MatchString(seg):
			return bad(`use letters, digits and "._@+-", separated by "/"`)
		case strings.HasSuffix(seg, fileExt):
			return bad(`segments cannot end in "` + fileExt + `"`)
		}
	}
	return nil
}

// fileName returns the path, relative to the store, of the file holding
// name. The kind is part of the file name so that listing needs no
// decryption. Its last element doubles as the systemd credential name,
// which is how systemd-creds decrypt authenticates a file by default.
func fileName(name string, kind Kind) string {
	return name + "." + string(kind) + fileExt
}

// parseFile is the inverse of fileName.
func parseFile(file string) (Entry, bool) {
	base, ok := strings.CutSuffix(file, fileExt)
	if !ok {
		return Entry{}, false
	}
	name, kind, ok := strings.CutLast(base, ".")
	if !ok {
		return Entry{}, false
	}
	if !kindRE.MatchString(kind) || validateName(name) != nil {
		return Entry{}, false
	}
	return Entry{Name: name, Kind: Kind(kind)}, true
}
