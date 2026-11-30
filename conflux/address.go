package conflux

import (
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/sha3"
)

// CIP-37 base32 excludes i, l, o, and q.
const cip37Alphabet = "abcdefghjkmnprstuvwxyz0123456789"

const (
	networkPrefixMain = "cfx"
	networkPrefixTest = "cfxtest"
)

// HexAddressFromUncompressedPubkey derives a Core Space address from a 65-byte key.
// It takes the last 20 Keccak-256 bytes and sets the user-address type nibble.
func HexAddressFromUncompressedPubkey(pub []byte) ([20]byte, error) {
	var out [20]byte
	if len(pub) != 65 || pub[0] != 0x04 {
		return out, fmt.Errorf("conflux: uncompressed secp256k1 pubkey required, got len=%d", len(pub))
	}
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write(pub[1:])
	sum := h.Sum(nil)
	copy(out[:], sum[12:])
	out[0] = (out[0] & 0x0f) | AddressTypeUser
	return out, nil
}

// EncodeCIP37 encodes a 20-byte address without optional type segments.
// Testnet uses cfxtest; mainnet uses cfx.
func EncodeCIP37(hexAddr [20]byte, testnet bool) (string, error) {
	prefix := networkPrefixMain
	if testnet {
		prefix = networkPrefixTest
	}
	payload := append([]byte{0x00}, hexAddr[:]...) // version-byte + addr
	five, err := convertBits(payload, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("conflux: convertBits: %w", err)
	}
	values := append(prefixExpand(prefix), five...)
	values = append(values, make([]byte, 8)...)
	mod := cashAddrPolymod(values) ^ 1
	checksum := make([]byte, 8)
	for i := 0; i < 8; i++ {
		checksum[i] = byte((mod >> uint(5*(7-i))) & 31)
	}
	combined := append(five, checksum...)
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteByte(':')
	for _, v := range combined {
		if int(v) >= len(cip37Alphabet) {
			return "", fmt.Errorf("conflux: invalid base32 value %d", v)
		}
		b.WriteByte(cip37Alphabet[v])
	}
	return b.String(), nil
}

// AddressFromUncompressedPubkey derives a canonical CIP-37 address.
func AddressFromUncompressedPubkey(pub []byte, testnet bool) (string, error) {
	hexAddr, err := HexAddressFromUncompressedPubkey(pub)
	if err != nil {
		return "", err
	}
	return EncodeCIP37(hexAddr, testnet)
}

// NormalizeAddress trims whitespace, lowercases, verifies the checksum, and
// re-encodes without intermediate option segments. Invalid addresses return an empty string.
func NormalizeAddress(addr string) string {
	a := strings.ToLower(strings.TrimSpace(addr))
	parts := strings.Split(a, ":")
	if len(parts) < 2 {
		return ""
	}
	prefix := parts[0]
	payloadRaw := parts[len(parts)-1]
	if prefix != networkPrefixMain && prefix != networkPrefixTest {
		return ""
	}
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			return ""
		}
		// Nonempty intermediate options do not affect the checksum or canonical payload.
		if !strings.HasPrefix(mid, "type.") {
			continue
		}
	}
	data := make([]byte, len(payloadRaw))
	for i := 0; i < len(payloadRaw); i++ {
		idx := strings.IndexByte(cip37Alphabet, payloadRaw[i])
		if idx < 0 {
			return ""
		}
		data[i] = byte(idx)
	}
	if len(data) < 8 {
		return ""
	}
	if cashAddrPolymod(append(prefixExpand(prefix), data...)) != 1 {
		return ""
	}
	payload, err := convertBits(data[:len(data)-8], 5, 8, false)
	if err != nil || len(payload) != 21 || payload[0] != 0x00 {
		return ""
	}
	// Re-encode without intermediate options so equivalent payloads share one form.
	var hexAddr [20]byte
	copy(hexAddr[:], payload[1:])
	out, err := EncodeCIP37(hexAddr, prefix == networkPrefixTest)
	if err != nil {
		return ""
	}
	return out
}

// CIP37Equal compares canonical payloads, including their network prefixes.
func CIP37Equal(a, b string) bool {
	na, nb := NormalizeAddress(a), NormalizeAddress(b)
	return na != "" && na == nb
}

// ValidateAddress validates supported CIP-37 addresses and rejects bare hex and eSpace forms.
func ValidateAddress(addr string) error {
	a := strings.TrimSpace(addr)
	lower := strings.ToLower(a)
	if strings.HasPrefix(lower, "0x") {
		return fmt.Errorf("conflux: eSpace/0x addresses are out of scope for conflux_v1")
	}
	if NormalizeAddress(a) == "" {
		return fmt.Errorf("conflux: invalid CIP-37 address %q", addr)
	}
	return nil
}

// NetworkPrefix returns cfx or cfxtest, or an empty string for an invalid address.
func NetworkPrefix(addr string) string {
	n := NormalizeAddress(addr)
	if n == "" {
		return ""
	}
	i := strings.IndexByte(n, ':')
	if i <= 0 {
		return ""
	}
	return n[:i]
}

// HexBytesFromCIP37 decodes a supported address into 20 bytes.
func HexBytesFromCIP37(addr string) ([20]byte, error) {
	var out [20]byte
	n := NormalizeAddress(addr)
	if n == "" {
		return out, fmt.Errorf("conflux: invalid address %q", addr)
	}
	parts := strings.Split(n, ":")
	payloadRaw := parts[len(parts)-1]
	data := make([]byte, len(payloadRaw))
	for i := 0; i < len(payloadRaw); i++ {
		data[i] = byte(strings.IndexByte(cip37Alphabet, payloadRaw[i]))
	}
	payload, err := convertBits(data[:len(data)-8], 5, 8, false)
	if err != nil || len(payload) != 21 {
		return out, fmt.Errorf("conflux: decode payload: %w", err)
	}
	copy(out[:], payload[1:])
	return out, nil
}

// HexStringFromCIP37 returns lowercase 0x-prefixed hex for transaction encoding.
func HexStringFromCIP37(addr string) (string, error) {
	b, err := HexBytesFromCIP37(addr)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(b[:]), nil
}

func prefixExpand(prefix string) []byte {
	out := make([]byte, 0, len(prefix)+1)
	for i := 0; i < len(prefix); i++ {
		out = append(out, prefix[i]&31)
	}
	out = append(out, 0)
	return out
}

func cashAddrPolymod(values []byte) uint64 {
	generators := [5]uint64{0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470}
	c := uint64(1)
	for _, v := range values {
		c0 := c >> 35
		c = ((c & 0x07ffffffff) << 5) ^ uint64(v)
		for i := 0; i < 5; i++ {
			if (c0>>uint(i))&1 == 1 {
				c ^= generators[i]
			}
		}
	}
	return c
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	var ret []byte
	maxv := byte((1 << toBits) - 1)
	for _, value := range data {
		if value>>fromBits != 0 {
			return nil, fmt.Errorf("conflux: convertBits overflow")
		}
		acc = (acc << fromBits) | uint32(value)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, byte((acc>>bits)&uint32(maxv)))
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte((acc<<(toBits-bits))&uint32(maxv)))
		}
	} else if bits >= fromBits || byte((acc<<(toBits-bits))&uint32(maxv)) != 0 {
		return nil, fmt.Errorf("conflux: convertBits padding")
	}
	return ret, nil
}
