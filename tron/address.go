package tron

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

var b58Alphabet = []byte("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

// AddressFromUncompressed derives a TRON Base58Check address from a 65-byte
// uncompressed secp256k1 public key (0x04 || X || Y).
func AddressFromUncompressed(uncompressed []byte) (string, error) {
	if len(uncompressed) != 65 || uncompressed[0] != 0x04 {
		return "", fmt.Errorf("tron: uncompressed pubkey must be 65 bytes starting with 0x04")
	}
	hash := crypto.Keccak256(uncompressed[1:])
	payload := append([]byte{0x41}, hash[12:]...)
	return base58CheckEncode(payload), nil
}

// AddressFromUncompressedHex accepts a hex-encoded uncompressed pubkey.
func AddressFromUncompressedHex(hexPub string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(hexPub), "0x"))
	if err != nil {
		return "", fmt.Errorf("tron: pubkey hex: %w", err)
	}
	return AddressFromUncompressed(raw)
}

// ValidateBase58Address checks checksum and 0x41 network prefix.
func ValidateBase58Address(address string) error {
	_, err := base58CheckDecode(address)
	return err
}

// HexAddress returns the 21-byte hex form (41 || 20-byte) for FullNode APIs.
func HexAddress(address string) (string, error) {
	payload, err := base58CheckDecode(address)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(payload), nil
}

func base58CheckEncode(payload []byte) string {
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	full := append(append([]byte{}, payload...), h2[:4]...)
	return base58Encode(full)
}

func base58Encode(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	n := new(big.Int).SetBytes(b)
	mod := big.NewInt(58)
	var enc []byte
	for n.Sign() > 0 {
		_, r := new(big.Int).DivMod(n, mod, new(big.Int))
		enc = append(enc, b58Alphabet[r.Int64()])
		n.Div(n, mod)
	}
	for i := 0; i < zeros; i++ {
		enc = append(enc, b58Alphabet[0])
	}
	for i, j := 0, len(enc)-1; i < j; i, j = i+1, j-1 {
		enc[i], enc[j] = enc[j], enc[i]
	}
	return string(enc)
}

func base58CheckDecode(address string) ([]byte, error) {
	s := strings.TrimSpace(address)
	if s == "" {
		return nil, fmt.Errorf("tron: empty Base58Check address")
	}
	n := new(big.Int)
	for i := 0; i < len(s); i++ {
		idx := bytes.IndexByte(b58Alphabet, s[i])
		if idx < 0 {
			return nil, fmt.Errorf("tron: invalid Base58Check character")
		}
		n.Mul(n, big.NewInt(58))
		n.Add(n, big.NewInt(int64(idx)))
	}
	decoded := n.Bytes()
	for i := 0; i < len(s) && s[i] == b58Alphabet[0]; i++ {
		decoded = append([]byte{0}, decoded...)
	}
	if len(decoded) != 25 {
		return nil, fmt.Errorf("tron: invalid Base58Check length")
	}
	payload := decoded[:21]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	if !bytes.Equal(decoded[21:], h2[:4]) || payload[0] != 0x41 {
		return nil, fmt.Errorf("tron: invalid Base58Check checksum")
	}
	return append([]byte(nil), payload...), nil
}
