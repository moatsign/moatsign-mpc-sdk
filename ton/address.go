package ton

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/ton/wallet"
)

// AddressFromPubKey derives a Wallet V5R1 raw address (workchain:hex) from a
// 32-byte Ed25519 public key.
func AddressFromPubKey(pub []byte, networkGlobalID int32) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("ton: pubkey length %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	if err := validateNetworkGlobalID(networkGlobalID); err != nil {
		return "", err
	}
	addr, err := wallet.AddressFromPubKey(ed25519.PublicKey(pub), wallet.ConfigV5R1Final{
		NetworkGlobalID: networkGlobalID,
		Workchain:       WorkchainBase,
	}, SubwalletNumber)
	if err != nil {
		return "", fmt.Errorf("ton: v5r1 address: %w", err)
	}
	return RawString(addr), nil
}

// RawString formats an address as workchain:lowercase-hex account id.
func RawString(addr *address.Address) string {
	if addr == nil {
		return ""
	}
	return fmt.Sprintf("%d:%s", addr.Workchain(), hex.EncodeToString(addr.Data()))
}

// ParseAddress accepts raw (workchain:hex) or user-friendly forms.
func ParseAddress(s string) (*address.Address, error) {
	a := strings.TrimSpace(s)
	if a == "" {
		return nil, fmt.Errorf("ton: empty address")
	}
	if strings.HasPrefix(a, "0x") || strings.HasPrefix(a, "0X") {
		return nil, fmt.Errorf("ton: must not use EVM 0x address")
	}
	if strings.Contains(a, ":") {
		addr, err := address.ParseRawAddr(a)
		if err != nil {
			return nil, fmt.Errorf("ton: parse raw address: %w", err)
		}
		return addr, nil
	}
	addr, err := address.ParseAddr(a)
	if err != nil {
		return nil, fmt.Errorf("ton: parse address: %w", err)
	}
	return addr, nil
}

// NormalizeAddress converts a parseable address to raw workchain:hex, or "".
func NormalizeAddress(s string) string {
	addr, err := ParseAddress(s)
	if err != nil {
		return ""
	}
	return RawString(addr)
}

func validateNetworkGlobalID(id int32) error {
	if id != NetworkGlobalIDMainnet && id != NetworkGlobalIDTestnet {
		return fmt.Errorf("ton: network_global_id must be %d or %d", NetworkGlobalIDMainnet, NetworkGlobalIDTestnet)
	}
	return nil
}

func parseSigningPubKey(hexStr string) ([]byte, error) {
	s := strings.TrimSpace(hexStr)
	if len(s) != 64 || strings.ToLower(s) != s {
		return nil, fmt.Errorf("ton: signing_pub_key must be 64 lower hex characters")
	}
	pub, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("ton: signing_pub_key: %w", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ton: signing_pub_key length %d", len(pub))
	}
	return pub, nil
}
