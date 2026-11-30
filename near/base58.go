package near

import (
	"fmt"
	"strings"

	"github.com/mr-tron/base58"
)

// DecodeBase58Hash32 requires Base58 decoding to exactly 32 bytes.
func DecodeBase58Hash32(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("near: empty base58")
	}
	raw, err := base58.Decode(s)
	if err != nil {
		return nil, fmt.Errorf("near: base58: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("near: base58 decoded len %d want 32", len(raw))
	}
	return raw, nil
}

// EncodeBase58 encodes NEAR-style Base58 without version or checksum.
func EncodeBase58(b []byte) string {
	return base58.Encode(b)
}

// DecodeNearPublicKey parses an ed25519-prefixed Base58 32-byte public key.
func DecodeNearPublicKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	const prefix = "ed25519:"
	if !strings.HasPrefix(strings.ToLower(s), prefix) {
		return nil, fmt.Errorf("near: public key must start with ed25519:")
	}
	body := s[len(prefix):]
	raw, err := base58.Decode(body)
	if err != nil {
		return nil, fmt.Errorf("near: public_key base58: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("near: ed25519 pubkey len %d", len(raw))
	}
	return raw, nil
}

// FormatNearPublicKey returns the ed25519-prefixed Base58 public-key form.
func FormatNearPublicKey(pub []byte) (string, error) {
	if len(pub) != 32 {
		return "", fmt.Errorf("near: ed25519 pubkey len %d", len(pub))
	}
	return "ed25519:" + base58.Encode(pub), nil
}
