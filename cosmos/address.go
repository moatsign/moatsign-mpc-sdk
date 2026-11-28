package cosmos

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"golang.org/x/crypto/ripemd160"
)

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// AccAddressFromUncompressed derives a cosmos-prefixed account address from a
// 65-byte uncompressed secp256k1 public key (0x04 || X || Y).
func AccAddressFromUncompressed(uncompressed []byte) (string, error) {
	pub, err := btcec.ParsePubKey(uncompressed)
	if err != nil {
		return "", fmt.Errorf("cosmos: parse pubkey: %w", err)
	}
	return AccAddressFromCompressed(pub.SerializeCompressed())
}

// AccAddressFromCompressed hashes a compressed secp256k1 key (SHA-256 then
// RIPEMD-160) and Bech32-encodes it with the Hub account prefix.
func AccAddressFromCompressed(compressed []byte) (string, error) {
	if len(compressed) != 33 {
		return "", fmt.Errorf("cosmos: compressed pubkey len %d", len(compressed))
	}
	sha := sha256.Sum256(compressed)
	r := ripemd160.New()
	if _, err := r.Write(sha[:]); err != nil {
		return "", err
	}
	return encodeBech32(Bech32HRP, r.Sum(nil))
}

// CompressedPubKeyHex returns uppercase hex of a compressed key from an
// uncompressed 65-byte pubkey.
func CompressedPubKeyHex(uncompressed []byte) (string, error) {
	pub, err := btcec.ParsePubKey(uncompressed)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(pub.SerializeCompressed())), nil
}

// DecodeAccAddress verifies the checksum and Hub account prefix.
func DecodeAccAddress(addr string) ([]byte, error) {
	a := strings.TrimSpace(addr)
	if a == "" {
		return nil, fmt.Errorf("cosmos: empty address")
	}
	if strings.HasPrefix(a, "0x") || strings.HasPrefix(a, "0X") {
		return nil, fmt.Errorf("cosmos: must not use EVM 0x address")
	}
	hrp, data, err := decodeBech32(a)
	if err != nil {
		return nil, err
	}
	if hrp != Bech32HRP {
		return nil, fmt.Errorf("cosmos: unexpected hrp %q", hrp)
	}
	program, err := convertBits(data, 5, 8, false)
	if err != nil {
		return nil, fmt.Errorf("cosmos: bech32 payload: %w", err)
	}
	if len(program) != 20 {
		return nil, fmt.Errorf("cosmos: acc address program len %d", len(program))
	}
	return program, nil
}

func encodeBech32(hrp string, program []byte) (string, error) {
	data, err := convertBits(program, 8, 5, true)
	if err != nil {
		return "", err
	}
	checksum := bech32Checksum(hrp, data)
	combined := append(data, checksum...)
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range combined {
		if int(v) >= len(bech32Charset) {
			return "", fmt.Errorf("cosmos bech32: invalid value")
		}
		sb.WriteByte(bech32Charset[v])
	}
	return sb.String(), nil
}

func decodeBech32(addr string) (hrp string, data []byte, err error) {
	if strings.ToLower(addr) != addr && strings.ToUpper(addr) != addr {
		return "", nil, fmt.Errorf("cosmos: bech32 mixed case")
	}
	addr = strings.ToLower(addr)
	pos := strings.LastIndexByte(addr, '1')
	if pos < 1 || pos+7 > len(addr) {
		return "", nil, fmt.Errorf("cosmos: invalid bech32 separator")
	}
	hrp = addr[:pos]
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 33 || hrp[i] > 126 {
			return "", nil, fmt.Errorf("cosmos: invalid bech32 hrp")
		}
	}
	dataPart := addr[pos+1:]
	decoded := make([]byte, 0, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		idx := strings.IndexByte(bech32Charset, dataPart[i])
		if idx < 0 {
			return "", nil, fmt.Errorf("cosmos: invalid bech32 character")
		}
		decoded = append(decoded, byte(idx))
	}
	if bech32Polymod(append(bech32HRPExpand(hrp), decoded...)) != 1 {
		return "", nil, fmt.Errorf("cosmos: bech32 checksum mismatch")
	}
	return hrp, decoded[:len(decoded)-6], nil
}

func bech32Checksum(hrp string, data []byte) []byte {
	values := append(bech32HRPExpand(hrp), data...)
	values = append(values, make([]byte, 6)...)
	polymod := bech32Polymod(values) ^ 1
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		out[i] = byte((polymod >> uint(5*(5-i))) & 31)
	}
	return out
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	generators := []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= generators[i]
			}
		}
	}
	return chk
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	var ret []byte
	maxv := byte((1 << toBits) - 1)
	for _, value := range data {
		if value>>fromBits != 0 {
			return nil, fmt.Errorf("convertBits: overflow")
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
		return nil, fmt.Errorf("convertBits: padding")
	}
	return ret, nil
}
