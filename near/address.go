package near

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// AddressFromPubKey returns near_implicit = lowercase hex of the Ed25519 pubkey.
func AddressFromPubKey(pub []byte) (string, error) {
	if len(pub) != 32 {
		return "", fmt.Errorf("near: ed25519 pubkey len %d", len(pub))
	}
	return hex.EncodeToString(pub), nil
}

// NormalizeAddress normalizes a 64-digit hexadecimal implicit account.
func NormalizeAddress(addr string) string {
	a := strings.TrimSpace(strings.ToLower(addr))
	a = strings.TrimPrefix(a, "0x")
	if len(a) != 64 {
		return ""
	}
	for _, c := range a {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return a
}

// ValidateAddress accepts only implicit accounts for native transfer plans.
func ValidateAddress(addr string) error {
	a := strings.TrimSpace(addr)
	if strings.Contains(a, ".") {
		return fmt.Errorf("near: named accounts are out of scope for near_transfer")
	}
	if NormalizeAddress(a) == "" {
		return fmt.Errorf("near: invalid implicit account %q", addr)
	}
	return nil
}
