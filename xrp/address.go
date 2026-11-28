package xrp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"golang.org/x/crypto/ripemd160"
)

// xrplBase58Alphabet is the case-sensitive alphabet used by classic XRPL addresses.
const xrplBase58Alphabet = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

// ClassicAddressFromCompressedPubkey hashes a compressed secp256k1 key with
// SHA-256 then RIPEMD-160, and encodes version 0 with XRPL Base58Check.
func ClassicAddressFromCompressedPubkey(compressed []byte) (string, error) {
	if len(compressed) != 33 {
		return "", fmt.Errorf("xrp: compressed pubkey len %d", len(compressed))
	}
	if _, err := btcec.ParsePubKey(compressed); err != nil {
		return "", fmt.Errorf("xrp: parse pubkey: %w", err)
	}
	sha := sha256.Sum256(compressed)
	ripe := ripemd160.New()
	_, _ = ripe.Write(sha[:])
	accountID := ripe.Sum(nil)
	return encodeClassicAccountID(accountID)
}

// ClassicAddressFromUncompressed derives the compressed form then encodes the classic address.
func ClassicAddressFromUncompressed(uncompressed []byte) (string, error) {
	comp, err := compressPubKey(uncompressed)
	if err != nil {
		return "", err
	}
	return ClassicAddressFromCompressedPubkey(comp)
}

// SigningPubKeyHex returns uppercase hex of the compressed form of a SEC1 pubkey.
func SigningPubKeyHex(raw []byte) (string, error) {
	comp, err := compressPubKey(raw)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(comp)), nil
}

// CompressedPubKeyHex is an alias that returns lowercase hex (tests / harnesses).
func CompressedPubKeyHex(raw []byte) (string, error) {
	comp, err := compressPubKey(raw)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(comp), nil
}

// DecodeClassicAccountID verifies Base58Check and returns the 20-byte AccountID.
func DecodeClassicAccountID(addr string) ([]byte, error) {
	a := strings.TrimSpace(addr)
	if a == "" {
		return nil, fmt.Errorf("xrp: empty classic address")
	}
	if strings.HasPrefix(a, "0x") || strings.HasPrefix(a, "0X") {
		return nil, fmt.Errorf("xrp: must not use EVM 0x address")
	}
	payload, err := xrplBase58CheckDecode(a)
	if err != nil {
		return nil, err
	}
	if len(payload) != 21 {
		return nil, fmt.Errorf("xrp: classic address payload length %d", len(payload))
	}
	if payload[0] != 0x00 {
		return nil, fmt.Errorf("xrp: classic address version 0x%02x", payload[0])
	}
	return append([]byte(nil), payload[1:]...), nil
}

func compressPubKey(raw []byte) ([]byte, error) {
	switch len(raw) {
	case 33:
		if _, err := btcec.ParsePubKey(raw); err != nil {
			return nil, err
		}
		return append([]byte(nil), raw...), nil
	case 65:
		pub, err := btcec.ParsePubKey(raw)
		if err != nil {
			return nil, err
		}
		return pub.SerializeCompressed(), nil
	default:
		return nil, fmt.Errorf("xrp: pubkey must be 33 or 65 bytes, got %d", len(raw))
	}
}

func decodeCompressedPubHex(hexStr string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		return nil, fmt.Errorf("xrp: pubkey hex: %w", err)
	}
	return compressPubKey(raw)
}

func encodeClassicAccountID(accountID []byte) (string, error) {
	if len(accountID) != 20 {
		return "", fmt.Errorf("xrp: account id len %d", len(accountID))
	}
	payload := append([]byte{0x00}, accountID...)
	return xrplBase58CheckEncode(payload), nil
}

func xrplBase58CheckEncode(payload []byte) string {
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	full := append(append([]byte{}, payload...), h2[:4]...)
	return xrplBase58Encode(full)
}

func xrplBase58CheckDecode(s string) ([]byte, error) {
	full, err := xrplBase58Decode(s)
	if err != nil {
		return nil, err
	}
	if len(full) < 5 {
		return nil, fmt.Errorf("xrp: classic address too short")
	}
	payload := full[:len(full)-4]
	sum := full[len(full)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	if sum[0] != h2[0] || sum[1] != h2[1] || sum[2] != h2[2] || sum[3] != h2[3] {
		return nil, fmt.Errorf("xrp: classic address checksum mismatch")
	}
	return payload, nil
}

func xrplBase58Encode(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	n := new(big.Int).SetBytes(b)
	mod := big.NewInt(58)
	var enc []byte
	for n.Sign() > 0 {
		_, r := new(big.Int).DivMod(n, mod, new(big.Int))
		enc = append(enc, xrplBase58Alphabet[r.Int64()])
		n.Div(n, mod)
	}
	for i := 0; i < zeros; i++ {
		enc = append(enc, xrplBase58Alphabet[0])
	}
	for i, j := 0, len(enc)-1; i < j; i, j = i+1, j-1 {
		enc[i], enc[j] = enc[j], enc[i]
	}
	return string(enc)
}

func xrplBase58Decode(s string) ([]byte, error) {
	zeros := 0
	for zeros < len(s) && s[zeros] == xrplBase58Alphabet[0] {
		zeros++
	}
	n := big.NewInt(0)
	base := big.NewInt(58)
	for i := zeros; i < len(s); i++ {
		idx := strings.IndexByte(xrplBase58Alphabet, s[i])
		if idx < 0 {
			return nil, fmt.Errorf("xrp: invalid classic address character")
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(idx)))
	}
	decoded := n.Bytes()
	out := make([]byte, zeros+len(decoded))
	copy(out[zeros:], decoded)
	return out, nil
}
