package doge

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ripemd160"
)

const (
	// PubKeyHashMainnet is the Dogecoin mainnet P2PKH version byte.
	PubKeyHashMainnet byte = 0x1e
	// PubKeyHashTestnet is the official testnet P2PKH version, distinct from testnet4.
	PubKeyHashTestnet byte = 0x71
	// PubKeyHashRegtest is Dogecoin Core regtest P2PKH (chainparams CRegTestParams = 111).
	// Distinct from testnet 0x71 — MPC must not map regtest→testnet for doge.
	PubKeyHashRegtest byte = 111
	// ScriptHashMainnet and ScriptHashTestnet identify P2SH payloads that validation rejects.
	ScriptHashMainnet byte = 22
	// ScriptHashTestnet is the testnet script-hash version byte.
	ScriptHashTestnet byte = 196

	b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// P2PKHAddressFromCompressedPubkey returns Dogecoin Base58Check for a compressed key.
// The network flag selects the mainnet or official testnet version byte (not regtest).
func P2PKHAddressFromCompressedPubkey(compressed []byte, testnet bool) (string, error) {
	if testnet {
		return P2PKHAddressForNetwork(compressed, NetworkTestnet)
	}
	return P2PKHAddressForNetwork(compressed, NetworkMainnet)
}

// P2PKHAddressForNetwork encodes with mainnet / testnet / regtest version bytes.
func P2PKHAddressForNetwork(compressed []byte, network string) (string, error) {
	if len(compressed) != 33 {
		return "", fmt.Errorf("doge: compressed pubkey len %d", len(compressed))
	}
	program, err := hash160(compressed)
	if err != nil {
		return "", err
	}
	version, err := versionForNetwork(network)
	if err != nil {
		return "", err
	}
	return base58CheckEncode(append([]byte{version}, program...)), nil
}

func versionForNetwork(network string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case NetworkMainnet, "dogecoin", "doge", "doge_mainnet":
		return PubKeyHashMainnet, nil
	case NetworkTestnet, "dogecoin_testnet", "doge_testnet":
		return PubKeyHashTestnet, nil
	case NetworkRegtest, "dogecoin_regtest", "doge_regtest":
		return PubKeyHashRegtest, nil
	default:
		return 0, fmt.Errorf("doge: unsupported network %q", network)
	}
}

// ValidateAddress accepts mainnet and official testnet P2PKH Base58Check addresses.
// P2SH, Bech32, Bitcoin/Litecoin prefixes and testnet4 addresses are rejected.
func ValidateAddress(addr string) error {
	a := strings.TrimSpace(addr)
	if a == "" {
		return fmt.Errorf("doge: empty address")
	}
	lower := strings.ToLower(a)
	if strings.HasPrefix(lower, "bc1") || strings.HasPrefix(lower, "tb1") ||
		strings.HasPrefix(lower, "ltc1") || strings.HasPrefix(lower, "tltc1") ||
		strings.HasPrefix(lower, "doge1") {
		return fmt.Errorf("doge: bech32 is not accepted")
	}
	if strings.HasPrefix(a, "T") {
		return fmt.Errorf("doge: testnet4 addresses are not accepted")
	}
	payload, err := base58CheckDecode(a)
	if err != nil {
		return err
	}
	if len(payload) != 21 {
		return fmt.Errorf("doge: unexpected payload length %d", len(payload))
	}
	switch payload[0] {
	case PubKeyHashMainnet, PubKeyHashTestnet, PubKeyHashRegtest:
		return nil
	case ScriptHashMainnet, ScriptHashTestnet:
		return fmt.Errorf("doge: p2sh is not accepted")
	default:
		return fmt.Errorf("doge: unsupported address version 0x%02x", payload[0])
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
			return nil, fmt.Errorf("doge: invalid base58 character")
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
		return nil, fmt.Errorf("doge: address too short")
	}
	payload := full[:len(full)-4]
	sum := full[len(full)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	if sum[0] != h2[0] || sum[1] != h2[1] || sum[2] != h2[2] || sum[3] != h2[3] {
		return nil, fmt.Errorf("doge: checksum mismatch")
	}
	return payload, nil
}
