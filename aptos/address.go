package aptos

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/sha3"
)

// AddressFromPubKey derives aptos_hex = sha3-256(pk‖0x00) as 0x+64 lower hex.
func AddressFromPubKey(pub []byte) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("aptos: pubkey length %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	h := sha3.New256()
	_, _ = h.Write(pub)
	_, _ = h.Write([]byte{0x00})
	return "0x" + hex.EncodeToString(h.Sum(nil)), nil
}

// NormalizeAddress returns lowercase prefixed 64-digit hex, or empty on invalid input.
func NormalizeAddress(addr string) string {
	a := strings.TrimSpace(addr)
	if a == "" {
		return ""
	}
	if !strings.HasPrefix(a, "0x") && !strings.HasPrefix(a, "0X") {
		a = "0x" + a
	}
	body := strings.ToLower(a[2:])
	if len(body) != 64 {
		return ""
	}
	for _, c := range body {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return "0x" + body
}

// ValidateAddress checks address syntax without checking chain account existence.
func ValidateAddress(addr string) error {
	if NormalizeAddress(addr) == "" {
		return fmt.Errorf("aptos: invalid address %q", addr)
	}
	return nil
}
