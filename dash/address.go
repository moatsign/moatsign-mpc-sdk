package dash

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ripemd160"
)

const (
	// PubKeyHashMainnet is the Dash mainnet P2PKH version byte.
	PubKeyHashMainnet byte = 76
	// PubKeyHashTestnet is the Dash testnet P2PKH version byte.
	PubKeyHashTestnet byte = 140
	// ScriptHashMainnet and ScriptHashTestnet identify P2SH payloads rejected by validation.
	ScriptHashMainnet byte = 16
	// ScriptHashTestnet is the testnet script-hash version byte.
	ScriptHashTestnet byte = 19

	b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// P2PKHAddressFromCompressedPubkey encodes a compressed key as Dash Base58Check.
// The network flag selects testnet version 140 or mainnet version 76.
func P2PKHAddressFromCompressedPubkey(compressed []byte, testnet bool) (string, error) {
	if len(compressed) != 33 {
		return "", fmt.Errorf("dash: compressed pubkey len %d", len(compressed))
	}
	program, err := hash160(compressed)
	if err != nil {
		return "", err
	}
	version := PubKeyHashMainnet
	if testnet {
		version = PubKeyHashTestnet
	}
	return base58CheckEncode(append([]byte{version}, program...)), nil
}

// ValidateAddress accepts Dash mainnet/testnet P2PKH Base58Check addresses.
// P2SH, Bech32 and other chains' address versions are rejected.
func ValidateAddress(addr string) error {
	a := strings.TrimSpace(addr)
	if a == "" {
		return fmt.Errorf("dash: empty address")
	}
	lower := strings.ToLower(a)
	if strings.HasPrefix(lower, "bc1") || strings.HasPrefix(lower, "tb1") ||
		strings.HasPrefix(lower, "ltc1") || strings.HasPrefix(lower, "tltc1") ||
		strings.HasPrefix(lower, "doge1") {
		return fmt.Errorf("dash: bech32 is not accepted")
	}
	if strings.HasPrefix(a, "D") || strings.HasPrefix(a, "n") {
		return fmt.Errorf("dash: dogecoin addresses are not accepted")
	}
	payload, err := base58CheckDecode(a)
	if err != nil {
		return err
	}
	if len(payload) != 21 {
		return fmt.Errorf("dash: unexpected payload length %d", len(payload))
	}
	switch payload[0] {
	case PubKeyHashMainnet, PubKeyHashTestnet:
		return nil
	case ScriptHashMainnet, ScriptHashTestnet:
		return fmt.Errorf("dash: p2sh is not accepted")
	default:
		return fmt.Errorf("dash: unsupported address version 0x%02x", payload[0])
	}
}

func hash160(b []byte) ([]byte, error) {
	sha := sha256.Sum256(b)
	r := ripemd160.New()
	if _, err := r.Write(sha[:]); err != nil {
		return nil, err
	}
	return r.Sum(nil), nil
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

func base58CheckDecode(s string) ([]byte, error) {
	n := big.NewInt(0)
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(b58Alphabet, s[i])
		if idx < 0 {
			return nil, fmt.Errorf("dash: invalid base58 character")
		}
		n.Mul(n, big.NewInt(58))
		n.Add(n, big.NewInt(int64(idx)))
	}
	decoded := n.Bytes()
	pad := 0
	for pad < len(s) && s[pad] == '1' {
		pad++
	}
	full := append(make([]byte, pad), decoded...)
	if len(full) < 5 {
		return nil, fmt.Errorf("dash: address too short")
	}
	payload := full[:len(full)-4]
	sum := full[len(full)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	if sum[0] != h2[0] || sum[1] != h2[1] || sum[2] != h2[2] || sum[3] != h2[3] {
		return nil, fmt.Errorf("dash: checksum mismatch")
	}
	return payload, nil
}
