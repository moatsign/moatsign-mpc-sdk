package filecoin

import (
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// ProtocolSecp256k1 is the f1/t1 address protocol byte.
const ProtocolSecp256k1 byte = 1

// base32Alphabet encodes lowercase Filecoin addresses without padding.
const base32Alphabet = "abcdefghijklmnopqrstuvwxyz234567"

// F1AddressFromUncompressedPubkey derives a robust address from a 65-byte key.
// The payload is BLAKE2b-160 of the key; the checksum is BLAKE2b-4 of protocol and payload.
// Testnet uses t1; mainnet uses f1.
func F1AddressFromUncompressedPubkey(pub []byte, testnet bool) (string, error) {
	if len(pub) != 65 || pub[0] != 0x04 {
		return "", fmt.Errorf("filecoin: uncompressed secp256k1 pubkey required, got len=%d", len(pub))
	}
	h, err := blake2b.New(20, nil)
	if err != nil {
		return "", fmt.Errorf("filecoin: blake2b-160: %w", err)
	}
	_, _ = h.Write(pub)
	payload := h.Sum(nil)

	ch, err := blake2b.New(4, nil)
	if err != nil {
		return "", fmt.Errorf("filecoin: blake2b-4: %w", err)
	}
	_, _ = ch.Write([]byte{ProtocolSecp256k1})
	_, _ = ch.Write(payload)
	checksum := ch.Sum(nil)

	encoded := encodeBase32(append(append([]byte{}, payload...), checksum...))
	prefix := "f"
	if testnet {
		prefix = "t"
	}
	return prefix + "1" + encoded, nil
}

// NormalizeAddress trims, lowercases, and validates an f1 or t1 address, returning empty on failure.
func NormalizeAddress(addr string) string {
	a := strings.ToLower(strings.TrimSpace(addr))
	if len(a) < 3 {
		return ""
	}
	if a[0] != 'f' && a[0] != 't' {
		return ""
	}
	if a[1] != '1' {
		return ""
	}
	payload, err := decodeBase32(a[2:])
	if err != nil || len(payload) != 24 { // 20 payload + 4 checksum
		return ""
	}
	want := payload[20:]
	got, err := addressChecksum(ProtocolSecp256k1, payload[:20])
	if err != nil || string(got) != string(want) {
		return ""
	}
	return a
}

// ValidateAddress accepts only valid f1/t1 secp256k1 robust addresses.
func ValidateAddress(addr string) error {
	a := strings.TrimSpace(addr)
	lower := strings.ToLower(a)
	switch {
	case strings.HasPrefix(lower, "0x"):
		return fmt.Errorf("filecoin: FEVM/0x addresses are out of scope for filecoin_v1")
	case len(lower) >= 2 && (lower[1] == '0' || lower[1] == '2' || lower[1] == '3' || lower[1] == '4'):
		return fmt.Errorf("filecoin: address protocol %q is out of scope for filecoin_v1", lower[:2])
	}
	if NormalizeAddress(a) == "" {
		return fmt.Errorf("filecoin: invalid f1/t1 address %q", addr)
	}
	return nil
}

// RobustF1Equal compares validated protocol and payload bytes, ignoring f/t network-prefix differences.
// Callers that require network identity must check it separately.
func RobustF1Equal(a, b string) bool {
	na, nb := NormalizeAddress(a), NormalizeAddress(b)
	if na == "" || nb == "" {
		return false
	}
	// Exclude only the network prefix from the comparison.
	return na[1:] == nb[1:]
}

func addressChecksum(protocol byte, payload []byte) ([]byte, error) {
	ch, err := blake2b.New(4, nil)
	if err != nil {
		return nil, err
	}
	_, _ = ch.Write([]byte{protocol})
	_, _ = ch.Write(payload)
	return ch.Sum(nil), nil
}

func encodeBase32(src []byte) string {
	const bitsPerChar = 5
	var out strings.Builder
	var acc uint32
	var bits uint
	for _, b := range src {
		acc = (acc << 8) | uint32(b)
		bits += 8
		for bits >= bitsPerChar {
			bits -= bitsPerChar
			idx := (acc >> bits) & 31
			out.WriteByte(base32Alphabet[idx])
		}
	}
	if bits > 0 {
		idx := (acc << (bitsPerChar - bits)) & 31
		out.WriteByte(base32Alphabet[idx])
	}
	return out.String()
}

func decodeBase32(s string) ([]byte, error) {
	var acc uint32
	var bits uint
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		var v byte
		switch {
		case c >= 'a' && c <= 'z':
			v = c - 'a'
		case c >= '2' && c <= '7':
			v = c - '2' + 26
		default:
			return nil, fmt.Errorf("filecoin: invalid base32 char %q", c)
		}
		acc = (acc << 5) | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	return out, nil
}
