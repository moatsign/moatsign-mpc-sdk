package sui

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// ValidatePlan checks frozen network, sender key, gas-object fields and amounts
// offline without obtaining current gas objects or balances.
func ValidatePlan(plan TransferPlan) error {
	switch plan.Network {
	case NetworkLocalnet, NetworkTestnet, NetworkMainnet:
	default:
		return fmt.Errorf("sui: network must be %s, %s or %s", NetworkLocalnet, NetworkTestnet, NetworkMainnet)
	}
	sender := NormalizeAddress(plan.Sender)
	recipient := NormalizeAddress(plan.Recipient)
	if sender == "" || sender != plan.Sender {
		return fmt.Errorf("sui: sender must be normalized 0x+64 lower hex")
	}
	if recipient == "" || recipient != plan.Recipient {
		return fmt.Errorf("sui: recipient must be normalized 0x+64 lower hex")
	}
	if sender == recipient {
		return fmt.Errorf("sui: sender and recipient must differ")
	}
	gasObj := NormalizeAddress(plan.GasObjectID)
	if gasObj == "" || gasObj != plan.GasObjectID {
		return fmt.Errorf("sui: gasObjectId must be normalized 0x+64 lower hex")
	}
	if _, err := parseNonNegDecimal("gasVersion", plan.GasVersion); err != nil {
		return err
	}
	if !isLowerHexDigest(plan.GasDigest) {
		return fmt.Errorf("sui: gasDigest must be 64 lower hex")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	derived, err := AddressFromPubKey(pub)
	if err != nil {
		return fmt.Errorf("sui: signingPubKeyHex: %w", err)
	}
	if derived != sender {
		return fmt.Errorf("sui: signingPubKeyHex does not match sender")
	}
	if _, err := parsePositiveDecimal("amount", plan.Amount); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("gasBudget", plan.GasBudget); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("gasPrice", plan.GasPrice); err != nil {
		return err
	}
	return nil
}

func parseSigningPubKey(s string) ([]byte, error) {
	if strings.TrimSpace(s) != s || len(s) != 64 || strings.ToLower(s) != s {
		return nil, fmt.Errorf("sui: signingPubKeyHex must be 64 lower hex characters")
	}
	pub, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("sui: signingPubKeyHex is not hex: %w", err)
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("sui: signingPubKeyHex must be 32 bytes")
	}
	return pub, nil
}

func parsePositiveDecimal(name, s string) (uint64, error) {
	n, err := parseNonNegDecimal(name, s)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("sui: %s must be positive", name)
	}
	return n, nil
}

func parseNonNegDecimal(name, s string) (uint64, error) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, fmt.Errorf("sui: %s must be a non-negative integer decimal string", name)
	}
	for i, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("sui: %s must be a non-negative integer decimal string", name)
		}
		if i == 0 && r == '0' && len(s) > 1 {
			return 0, fmt.Errorf("sui: %s must not have leading zeros", name)
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("sui: %s is out of range", name)
	}
	return n, nil
}

func isLowerHexDigest(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
