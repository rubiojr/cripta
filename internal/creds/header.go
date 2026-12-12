package creds

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// HeaderSize is the length of the ID that starts every encrypted
// credential and names the key it was sealed with.
const HeaderSize = 16

// Header is that ID.
type Header [HeaderSize]byte

func mustHeader(s string) Header {
	var h Header
	if n, err := hex.Decode(h[:], []byte(s)); err != nil || n != HeaderSize {
		panic("creds: bad header literal " + s)
	}
	return h
}

// Credential IDs, from systemd's src/shared/creds-util.h (v262).
var (
	HeaderHostTPM2Scoped            = mustHeader("ef4ac13679a9480ea7db68897f9f165d")
	HeaderHostTPM2PKScoped          = mustHeader("adbc4ca3efb64201ba881b6f2e4095ea")
	HeaderHostTPM2ScopedPinnedSRK   = mustHeader("2a1f877a4275431ab3f9ed1f5d8f6601")
	HeaderHostTPM2PKScopedPinnedSRK = mustHeader("16e492949f94400286758f94b7c52bc7")
	HeaderHost                      = mustHeader("5a1c6a86df9d4096b1d5a65e0862f19a")
	HeaderHostScoped                = mustHeader("55b9ed1d38594d43a8319d2ebb332ac6")
	HeaderNull                      = mustHeader("058469daf6f54324800549da0f8ea2fb")

	headerTPM2                = mustHeader("0c7cc07b117645919c4b0bea08bc20fe")
	headerTPM2PK              = mustHeader("faf7eb9341e3412ca1a436f95a29362f")
	headerHostTPM2            = mustHeader("93a894094874449090caf2fc93cab553")
	headerHostTPM2PK          = mustHeader("af4950a849134eb1a73846304ff30c05")
	headerTPM2PinnedSRK       = mustHeader("d4062dfb71ad4c86804b40ef1180f1fc")
	headerTPM2PKPinnedSRK     = mustHeader("5e2d5c7603724eaf843c6fb5f64098f5")
	headerHostTPM2PinnedSRK   = mustHeader("1414258818a240cd900bce862db5c7b9")
	headerHostTPM2PKPinnedSRK = mustHeader("afbfeaaceb6a4a3795419d135c47f37b")
)

// accepted are the only credentials cripta reads or writes: bound to the
// host key, the TPM2 and the user's UID.
var accepted = map[Header]string{
	HeaderHostTPM2Scoped:            "host key + TPM2, user scoped",
	HeaderHostTPM2PKScoped:          "host key + TPM2 (signed PCR policy), user scoped",
	HeaderHostTPM2ScopedPinnedSRK:   "host key + TPM2 (pinned SRK), user scoped",
	HeaderHostTPM2PKScopedPinnedSRK: "host key + TPM2 (signed PCR policy, pinned SRK), user scoped",
}

// rejected names the other key types, for error messages.
var rejected = map[Header]string{
	HeaderHost:                "host key only, system scoped",
	HeaderHostScoped:          "host key only, no TPM2",
	HeaderNull:                "null key, not encrypted",
	headerTPM2:                "TPM2, system scoped",
	headerTPM2PK:              "TPM2, system scoped",
	headerHostTPM2:            "host key + TPM2, system scoped",
	headerHostTPM2PK:          "host key + TPM2, system scoped",
	headerTPM2PinnedSRK:       "TPM2, system scoped",
	headerTPM2PKPinnedSRK:     "TPM2, system scoped",
	headerHostTPM2PinnedSRK:   "host key + TPM2, system scoped",
	headerHostTPM2PKPinnedSRK: "host key + TPM2, system scoped",
}

// ParseHeader reads the ID from a Base64 credential.
func ParseHeader(blob string) (Header, error) {
	var h Header
	// 24 Base64 characters decode to 18 bytes, enough for the ID.
	const prefix = 24
	if len(blob) < prefix {
		return h, fmt.Errorf("%w: too short to be a credential", ErrCorrupt)
	}
	raw, err := base64.StdEncoding.DecodeString(blob[:prefix])
	if err != nil {
		return h, fmt.Errorf("%w: not Base64", ErrCorrupt)
	}
	copy(h[:], raw)
	return h, nil
}

// Describe names the key type a Base64 credential was sealed with.
func Describe(blob string) string {
	h, err := ParseHeader(blob)
	if err != nil {
		return "unknown"
	}
	if s, ok := accepted[h]; ok {
		return s
	}
	if s, ok := rejected[h]; ok {
		return s
	}
	return "unknown key type " + hex.EncodeToString(h[:])
}

// CheckSealed returns nil only for a credential bound to the host key, the
// TPM2 and a user. A host-only credential yields ErrNoTPM2; anything else
// ErrCorrupt.
func CheckSealed(blob string) error {
	h, err := ParseHeader(blob)
	if err != nil {
		return err
	}
	if _, ok := accepted[h]; ok {
		return nil
	}
	if h == HeaderHostScoped {
		return fmt.Errorf("%w: credential is sealed with the host key only, not the TPM2", ErrNoTPM2)
	}
	if s, ok := rejected[h]; ok {
		return fmt.Errorf("%w: sealed with %s", ErrCorrupt, s)
	}
	return fmt.Errorf("%w: unknown key type %s", ErrCorrupt, hex.EncodeToString(h[:]))
}
