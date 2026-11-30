package filecoin

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// UnsignedMessage contains native MethodSend fields.
// Params are encoded as an empty CBOR byte string, rather than null.
type UnsignedMessage struct {
	Version    uint64
	To         string // Human-readable f1/t1 address.
	From       string
	Nonce      uint64
	Value      *big.Int // attoFIL
	GasLimit   int64
	GasFeeCap  *big.Int
	GasPremium *big.Int
	Method     uint64
}

// SerializeCBOR serializes unsigned fields in the Lotus-compatible CBOR order.
func (m UnsignedMessage) SerializeCBOR() ([]byte, error) {
	if m.Version != 0 {
		return nil, fmt.Errorf("filecoin message: version must be 0")
	}
	if m.Method != MethodSend {
		return nil, fmt.Errorf("filecoin message: method must be 0 for native send")
	}
	toPayload, err := addressPayload(m.To)
	if err != nil {
		return nil, fmt.Errorf("filecoin message: to: %w", err)
	}
	fromPayload, err := addressPayload(m.From)
	if err != nil {
		return nil, fmt.Errorf("filecoin message: from: %w", err)
	}
	if m.Value == nil || m.Value.Sign() < 0 {
		return nil, fmt.Errorf("filecoin message: value required")
	}
	if m.GasFeeCap == nil || m.GasFeeCap.Sign() < 0 {
		return nil, fmt.Errorf("filecoin message: gas_fee_cap required")
	}
	if m.GasPremium == nil || m.GasPremium.Sign() < 0 {
		return nil, fmt.Errorf("filecoin message: gas_premium required")
	}
	if m.GasLimit < 0 {
		return nil, fmt.Errorf("filecoin message: gas_limit must be >= 0")
	}

	var out []byte
	out = append(out, 0x8a) // array(10)
	out = append(out, cborUint(m.Version)...)
	out = append(out, cborBytes(toPayload)...)
	out = append(out, cborBytes(fromPayload)...)
	out = append(out, cborUint(m.Nonce)...)
	out = append(out, cborBigInt(m.Value)...)
	out = append(out, cborInt64(m.GasLimit)...)
	out = append(out, cborBigInt(m.GasFeeCap)...)
	out = append(out, cborBigInt(m.GasPremium)...)
	out = append(out, cborUint(m.Method)...)
	out = append(out, 0x40) // Params = empty bytes
	return out, nil
}

// MessageCIDBytes returns the CIDv1 binary encoding using dag-cbor and BLAKE2b-256.
// The signing digest is BLAKE2b-256 of these CID bytes; a different multihash changes the message identity.
func (m UnsignedMessage) MessageCIDBytes() ([]byte, error) {
	raw, err := m.SerializeCBOR()
	if err != nil {
		return nil, err
	}
	sum := blake2b.Sum256(raw)
	// CIDv1 = 0x01 | 0x71 (dag-cbor) | uvarint(0xb220) | 0x20 | blake2b-256 digest
	out := make([]byte, 0, 7+32)
	out = append(out, 0x01, 0x71)
	out = append(out, putUvarint(0xb220)...)
	out = append(out, 0x20)
	out = append(out, sum[:]...)
	return out, nil
}

func putUvarint(x uint64) []byte {
	var buf [10]byte
	n := 0
	for x >= 0x80 {
		buf[n] = byte(x) | 0x80
		x >>= 7
		n++
	}
	buf[n] = byte(x)
	return buf[:n+1]
}

func addressPayload(addr string) ([]byte, error) {
	n := NormalizeAddress(addr)
	if n == "" {
		return nil, fmt.Errorf("invalid address %q", addr)
	}
	decoded, err := decodeBase32(n[2:])
	if err != nil {
		return nil, err
	}
	if len(decoded) != 24 {
		return nil, fmt.Errorf("address payload length %d", len(decoded))
	}
	// on-wire address bytes = protocol || payload (no checksum)
	return append([]byte{ProtocolSecp256k1}, decoded[:20]...), nil
}

func cborUint(n uint64) []byte {
	switch {
	case n < 24:
		return []byte{byte(n)}
	case n <= 0xff:
		return []byte{0x18, byte(n)}
	case n <= 0xffff:
		return []byte{0x19, byte(n >> 8), byte(n)}
	case n <= 0xffffffff:
		b := make([]byte, 5)
		b[0] = 0x1a
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b
	default:
		b := make([]byte, 9)
		b[0] = 0x1b
		binary.BigEndian.PutUint64(b[1:], n)
		return b
	}
}

func cborInt64(n int64) []byte {
	if n >= 0 {
		return cborUint(uint64(n))
	}
	// major type 1: negative
	u := uint64(-n - 1)
	switch {
	case u < 24:
		return []byte{0x20 | byte(u)}
	case u <= 0xff:
		return []byte{0x38, byte(u)}
	case u <= 0xffff:
		return []byte{0x39, byte(u >> 8), byte(u)}
	case u <= 0xffffffff:
		b := make([]byte, 5)
		b[0] = 0x3a
		binary.BigEndian.PutUint32(b[1:], uint32(u))
		return b
	default:
		b := make([]byte, 9)
		b[0] = 0x3b
		binary.BigEndian.PutUint64(b[1:], u)
		return b
	}
}

func cborBytes(b []byte) []byte {
	n := len(b)
	var hdr []byte
	switch {
	case n < 24:
		hdr = []byte{0x40 | byte(n)}
	case n <= 0xff:
		hdr = []byte{0x58, byte(n)}
	case n <= 0xffff:
		hdr = []byte{0x59, byte(n >> 8), byte(n)}
	default:
		hdr = make([]byte, 5)
		hdr[0] = 0x5a
		binary.BigEndian.PutUint32(hdr[1:], uint32(n))
	}
	return append(hdr, b...)
}

// cborBigInt uses the Filecoin integer byte-string representation without CBOR bignum tags.
// Positive and negative values use 0x00 and 0x01 prefixes; zero is an empty byte string.
func cborBigInt(n *big.Int) []byte {
	if n == nil || n.Sign() == 0 {
		return []byte{0x40} // empty byte string
	}
	abs := new(big.Int).Abs(n)
	raw := abs.Bytes()
	prefix := byte(0x00)
	if n.Sign() < 0 {
		prefix = 0x01
	}
	return cborBytes(append([]byte{prefix}, raw...))
}

// NetworkPrefix returns f or t for a supported address.
func NetworkPrefix(addr string) string {
	a := strings.ToLower(strings.TrimSpace(addr))
	if len(a) == 0 {
		return ""
	}
	return a[:1]
}
