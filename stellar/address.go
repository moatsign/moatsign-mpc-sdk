package stellar

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// StrKey account-public-key version byte (SEP-0023).
const versionByteAccountID byte = 6 << 3 // 48

const strkeyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// AddressFromPubKey encodes a 32-byte Ed25519 key as a StrKey account address.
func AddressFromPubKey(pub []byte) (string, error) {
	return AccountAddressFromEd25519Pub(pub)
}

// AccountAddressFromEd25519Pub encodes a 32-byte key as a StrKey account.
func AccountAddressFromEd25519Pub(pub []byte) (string, error) {
	if len(pub) != 32 {
		return "", fmt.Errorf("stellar: ed25519 pubkey len %d", len(pub))
	}
	payload := make([]byte, 35)
	payload[0] = versionByteAccountID
	copy(payload[1:33], pub)
	cs := crc16XModem(payload[:33])
	binary.LittleEndian.PutUint16(payload[33:], cs)
	return encodeStrKeyBase32(payload), nil
}

// DecodeAccountID verifies StrKey and returns its 32-byte account public key.
func DecodeAccountID(addr string) ([]byte, error) {
	a := NormalizeAddress(addr)
	if a == "" {
		return nil, fmt.Errorf("stellar: empty address")
	}
	if strings.HasPrefix(a, "0x") || strings.HasPrefix(a, "0X") {
		return nil, fmt.Errorf("stellar: must not use EVM 0x address")
	}
	raw, err := decodeStrKeyBase32(a)
	if err != nil {
		return nil, err
	}
	if len(raw) != 35 {
		return nil, fmt.Errorf("stellar: strkey payload len %d", len(raw))
	}
	if raw[0] != versionByteAccountID {
		return nil, fmt.Errorf("stellar: unexpected version byte %d", raw[0])
	}
	want := crc16XModem(raw[:33])
	got := binary.LittleEndian.Uint16(raw[33:])
	if want != got {
		return nil, fmt.Errorf("stellar: strkey checksum mismatch")
	}
	out := make([]byte, 32)
	copy(out, raw[1:33])
	return out, nil
}

// NormalizeAddress trims whitespace while retaining StrKey case.
func NormalizeAddress(addr string) string {
	return strings.TrimSpace(addr)
}

// ValidateAddress checks a Stellar StrKey account public-key address.
func ValidateAddress(addr string) error {
	_, err := DecodeAccountID(addr)
	return err
}

func crc16XModem(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func encodeStrKeyBase32(data []byte) string {
	var out strings.Builder
	out.Grow((len(data)*8 + 4) / 5)
	var buf uint32
	bits := 0
	for _, b := range data {
		buf = (buf << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(strkeyAlphabet[(buf>>uint(bits))&31])
		}
	}
	if bits > 0 {
		out.WriteByte(strkeyAlphabet[(buf<<uint(5-bits))&31])
	}
	return out.String()
}

func decodeStrKeyBase32(s string) ([]byte, error) {
	var buf uint32
	bits := 0
	out := make([]byte, 0, (len(s)*5)/8)
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(strkeyAlphabet, s[i])
		if idx < 0 {
			idx = strings.IndexByte(strkeyAlphabet, byte(strings.ToUpper(string(s[i]))[0]))
			if idx < 0 {
				return nil, fmt.Errorf("stellar: invalid strkey character")
			}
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