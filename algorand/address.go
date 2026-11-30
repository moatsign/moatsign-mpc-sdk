package algorand

import (
	"crypto/sha512"
	"fmt"
	"strings"
)

const algoAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// AddressFromPubKey encodes a 32-byte Ed25519 key as an Algorand address.
func AddressFromPubKey(pub []byte) (string, error) {
	return AccountAddressFromEd25519Pub(pub)
}

// AccountAddressFromEd25519Pub encodes a 32-byte key with SHA512/256 checksum suffix.
func AccountAddressFromEd25519Pub(pub []byte) (string, error) {
	if len(pub) != 32 {
		return "", fmt.Errorf("algorand: ed25519 pubkey len %d", len(pub))
	}
	sum := sha512.Sum512_256(pub)
	payload := append(append([]byte(nil), pub...), sum[len(sum)-4:]...)
	return encodeBase32(payload), nil
}

// DecodeAddress verifies the checksum and returns the 32-byte public key.
func DecodeAddress(addr string) ([]byte, error) {
	a := NormalizeAddress(addr)
	if a == "" {
		return nil, fmt.Errorf("algorand: empty address")
	}
	raw, err := decodeBase32(a)
	if err != nil {
		return nil, err
	}
	if len(raw) != 36 {
		return nil, fmt.Errorf("algorand: address payload len %d", len(raw))
	}
	pub := raw[:32]
	sum := sha512.Sum512_256(pub)
	want := sum[len(sum)-4:]
	for i := 0; i < 4; i++ {
		if raw[32+i] != want[i] {
			return nil, fmt.Errorf("algorand: checksum mismatch")
		}
	}
	out := make([]byte, 32)
	copy(out, pub)
	return out, nil
}

// NormalizeAddress trims and uppercases canonical Algorand Base32 address text.
func NormalizeAddress(addr string) string {
	return strings.ToUpper(strings.TrimSpace(addr))
}

// ValidateAddress verifies the Algorand address encoding and checksum.
func ValidateAddress(addr string) error {
	_, err := DecodeAddress(addr)
	return err
}

func encodeBase32(data []byte) string {
	var out strings.Builder
	var buf uint32
	bits := 0
	for _, b := range data {
		buf = (buf << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(algoAlphabet[(buf>>uint(bits))&31])
		}
	}
	if bits > 0 {
		out.WriteByte(algoAlphabet[(buf<<uint(5-bits))&31])
	}
	return out.String()
}

func decodeBase32(s string) ([]byte, error) {
	var buf uint32
	bits := 0
	out := make([]byte, 0, (len(s)*5)/8)
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(algoAlphabet, s[i])
		if idx < 0 {
			return nil, fmt.Errorf("algorand: invalid base32 character")
		}
		buf = (buf << 5) | uint32(idx)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buf>>uint(bits)))
		}
	}
	return out, nil
}