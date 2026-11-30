package kaspa

import (
	"fmt"
	"strings"
)

const (
	// PrefixMainnet and PrefixTestnet are address prefixes without the colon separator.
	PrefixMainnet = "kaspa"
	// PrefixTestnet is the testnet address prefix without its colon separator.
	PrefixTestnet = "kaspatest"

	// VersionPubKeyECDSA identifies 33-byte compressed ECDSA public keys.
	// The supported address contract rejects Schnorr and script-hash versions.
	VersionPubKeyECDSA byte = 0x01
	versionPubKey      byte = 0x00
	versionScriptHash  byte = 0x08
)

// AddressEncoding identifies Kaspa address encoding.
const AddressEncoding = AddressEncodingBech32

// ECDSAAddressFromCompressedPubkey encodes a compressed public key as a Kaspa ECDSA address.
// Testnet uses kaspatest; mainnet uses kaspa.
func ECDSAAddressFromCompressedPubkey(compressed []byte, testnet bool) (string, error) {
	if len(compressed) != 33 {
		return "", fmt.Errorf("kaspa: compressed pubkey len %d", len(compressed))
	}
	if compressed[0] != 0x02 && compressed[0] != 0x03 {
		return "", fmt.Errorf("kaspa: compressed pubkey prefix 0x%02x", compressed[0])
	}
	prefix := PrefixMainnet
	if testnet {
		prefix = PrefixTestnet
	}
	return encodeBech32(prefix, compressed, VersionPubKeyECDSA), nil
}

// ValidateAddress accepts only kaspa/kaspatest ECDSA P2PK addresses with version 1.
func ValidateAddress(addr string) error {
	a := strings.TrimSpace(addr)
	if a == "" {
		return fmt.Errorf("kaspa: empty address")
	}
	lower := strings.ToLower(a)
	if strings.HasPrefix(lower, "bc1") || strings.HasPrefix(lower, "tb1") ||
		strings.HasPrefix(lower, "ltc1") || strings.HasPrefix(lower, "tltc1") ||
		strings.HasPrefix(lower, "doge1") {
		return fmt.Errorf("kaspa: bitcoin-family bech32 is not accepted")
	}
	prefix, payload, version, err := decodeBech32(a)
	if err != nil {
		return err
	}
	switch prefix {
	case PrefixMainnet, PrefixTestnet:
	default:
		return fmt.Errorf("kaspa: unsupported address prefix %q", prefix)
	}
	switch version {
	case VersionPubKeyECDSA:
		if len(payload) != 33 {
			return fmt.Errorf("kaspa: ecdsa payload length %d", len(payload))
		}
		if payload[0] != 0x02 && payload[0] != 0x03 {
			return fmt.Errorf("kaspa: ecdsa pubkey prefix 0x%02x", payload[0])
		}
		return nil
	case versionPubKey:
		return fmt.Errorf("kaspa: schnorr pubkey address is not accepted")
	case versionScriptHash:
		return fmt.Errorf("kaspa: script hash address is not accepted")
	default:
		return fmt.Errorf("kaspa: unsupported address version 0x%02x", version)
	}
}
