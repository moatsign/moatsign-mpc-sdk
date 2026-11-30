package icarus

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

const (
	Bech32HRPTest    = "addr_test"
	Bech32HRPMainnet = "addr"

	AddressTypeEnterpriseKey byte = 6
	NetworkIDPreprod         byte = 0
	NetworkIDMainnet         byte = 1
)

// EnterpriseAddressFromPaymentPub derives a type-6 Enterprise address.
// testnet=true → preprod network ID 0 / addr_test (Hub TESTNET).
func EnterpriseAddressFromPaymentPub(pub []byte, testnet bool) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("icarus: ed25519 pubkey len %d", len(pub))
	}
	h, err := blake2b.New(28, nil)
	if err != nil {
		return "", fmt.Errorf("icarus: blake2b-224: %w", err)
	}
	if _, err := h.Write(pub); err != nil {
		return "", err
	}
	keyHash := h.Sum(nil)
	networkID := NetworkIDMainnet
	hrp := Bech32HRPMainnet
	if testnet {
		networkID = NetworkIDPreprod
		hrp = Bech32HRPTest
	}
	header := (AddressTypeEnterpriseKey << 4) | networkID
	payload := append([]byte{header}, keyHash...)
	conv, err := convertBits(payload, 8, 5, true)
	if err != nil {
		return "", err
	}
	return bech32Encode(hrp, conv)
}

// ValidateEnterpriseAddress checks prefix and minimum length (not full checksum decode).
func ValidateEnterpriseAddress(addr string, testnet bool) error {
	a := strings.TrimSpace(addr)
	if a == "" {
		return fmt.Errorf("icarus: empty address")
	}
	wantHRP := Bech32HRPMainnet
	if testnet {
		wantHRP = Bech32HRPTest
	}
	if !strings.HasPrefix(a, wantHRP+"1") {
		return fmt.Errorf("icarus: expect %s… Enterprise address", wantHRP)
	}
	if len(a) < len(wantHRP)+1+40 {
		return fmt.Errorf("icarus: address too short")
	}
	return nil
}
