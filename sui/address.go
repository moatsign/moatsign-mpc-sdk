package sui

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// AddressFromPubKey derives a single-key Sui address as BLAKE2b-256 of the
// zero Ed25519 scheme flag followed by the 32-byte public key.
func AddressFromPubKey(pub []byte) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("sui: pubkey length %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	h, err := blake2b.New256(nil)
	if err != nil {
		return "", fmt.Errorf("sui: blake2b: %w", err)
	}
	if _, err := h.Write([]byte{0x00}); err != nil {
		return "", err
	}
	if _, err := h.Write(pub); err != nil {
		return "", err
	}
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
		return fmt.Errorf("sui: invalid address %q", addr)
	}
	return nil
}

// ObjectDigestBase58ToHex converts a JSON-RPC Base58 object digest to 64 lower hex.
func ObjectDigestBase58ToHex(digest string) (string, error) {
	raw, err := decodeBase58(strings.TrimSpace(digest))
	if err != nil {
		return "", fmt.Errorf("sui object digest: %w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("sui object digest: decoded len %d want 32", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

const objectDigestBase58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var objectDigestBase58Index = func() [256]int8 {
	var idx [256]int8
	for i := range idx {
		idx[i] = -1
	}
	for i, c := range objectDigestBase58Alphabet {
		idx[byte(c)] = int8(i)
	}
	return idx
}()

func decodeBase58(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("empty base58")
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	var n []byte
	for _, c := range s {
		d := objectDigestBase58Index[byte(c)]
		if d < 0 {
			return nil, fmt.Errorf("invalid character %q", c)
		}
		carry := int(d)
		for i := 0; i < len(n); i++ {
			carry += int(n[i]) * 58
			n[i] = byte(carry & 0xff)
			carry >>= 8
		}
		for carry > 0 {
			n = append(n, byte(carry&0xff))
			carry >>= 8
		}
	}
	out := make([]byte, zeros+len(n))
	for i := range out[zeros:] {
		out[len(out)-1-i] = n[i]
	}
	return out, nil
}
