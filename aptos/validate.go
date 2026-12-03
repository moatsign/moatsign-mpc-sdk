package aptos

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// ValidatePlan checks Aptos-family network, chain ID, key binding and amounts offline.
func ValidatePlan(plan TransferPlan) error {
	return validatePlan(plan, familyAptos)
}

type familyKind int

const (
	familyAptos familyKind = iota
	familyMovement
)

func validatePlan(plan TransferPlan, family familyKind) error {
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	switch family {
	case familyAptos:
		switch net {
		case NetworkMainnet, NetworkTestnet, NetworkDevnet, NetworkLocal:
		default:
			return fmt.Errorf("aptos: network must be %s, %s, %s or %s", NetworkMainnet, NetworkTestnet, NetworkDevnet, NetworkLocal)
		}
	case familyMovement:
		switch net {
		case "movement-mainnet", "movement-testnet", "movement-local":
		default:
			return fmt.Errorf("movement: network must be movement-mainnet, movement-testnet or movement-local")
		}
	}
	chainID, err := parseU8("chainId", plan.ChainID)
	if err != nil {
		return err
	}
	switch family {
	case familyAptos:
		switch net {
		case NetworkDevnet:
			// Devnet chain ID resets; never allow mainnet id under a non-mainnet label.
			if chainID == ChainIDMainnet {
				return fmt.Errorf("aptos: %s must not use mainnet chainId %d", NetworkDevnet, ChainIDMainnet)
			}
		default:
			if chainID != ChainIDTestnet && chainID != ChainIDMainnet {
				return fmt.Errorf("aptos: chainId must be %d or %d", ChainIDTestnet, ChainIDMainnet)
			}
			// Local fixtures may still use testnet chain id 2.
		}
	case familyMovement:
		if chainID != 250 && chainID != 126 {
			return fmt.Errorf("movement: chainId must be 250 (testnet) or 126 (mainnet)")
		}
	}
	if _, err := parseNonNegDecimal("sequenceNumber", plan.SequenceNumber); err != nil {
		return err
	}
	from := NormalizeAddress(plan.FromAddress)
	to := NormalizeAddress(plan.ToAddress)
	if from == "" || from != plan.FromAddress {
		return fmt.Errorf("aptos: fromAddress must be normalized 0x+64 lower hex")
	}
	if to == "" || to != plan.ToAddress {
		return fmt.Errorf("aptos: toAddress must be normalized 0x+64 lower hex")
	}
	if from == to {
		return fmt.Errorf("aptos: fromAddress and toAddress must differ")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	derived, err := AddressFromPubKey(pub)
	if err != nil {
		return fmt.Errorf("aptos: signingPubKeyHex: %w", err)
	}
	if derived != from {
		return fmt.Errorf("aptos: signingPubKeyHex does not match fromAddress")
	}
	if _, err := parsePositiveDecimal("amount", plan.Amount); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("maxGasAmount", plan.MaxGasAmount); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("gasUnitPrice", plan.GasUnitPrice); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("expirationTimestampSecs", plan.ExpirationTimestampSecs); err != nil {
		return err
	}
	return nil
}

func parseSigningPubKey(s string) ([]byte, error) {
	if strings.TrimSpace(s) != s || len(s) != 64 || strings.ToLower(s) != s {
		return nil, fmt.Errorf("aptos: signingPubKeyHex must be 64 lower hex characters")
	}
	pub, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("aptos: signingPubKeyHex is not hex: %w", err)
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("aptos: signingPubKeyHex must be 32 bytes")
	}
	return pub, nil
}

func parseU8(name, s string) (uint8, error) {
	n, err := parseNonNegDecimal(name, s)
	if err != nil {
		return 0, err
	}
	if n > 255 {
		return 0, fmt.Errorf("aptos: %s out of u8 range", name)
	}
	return uint8(n), nil
}

func parsePositiveDecimal(name, s string) (uint64, error) {
	n, err := parseNonNegDecimal(name, s)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("aptos: %s must be positive", name)
	}
	return n, nil
}

func parseNonNegDecimal(name, s string) (uint64, error) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, fmt.Errorf("aptos: %s must be a non-negative integer decimal string", name)
	}
	for i, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("aptos: %s must be a non-negative integer decimal string", name)
		}
		if i == 0 && r == '0' && len(s) > 1 {
			return 0, fmt.Errorf("aptos: %s must not have leading zeros", name)
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("aptos: %s is out of range", name)
	}
	return n, nil
}

// ValidateMovementPlan is used by package movement.
func ValidateMovementPlan(plan TransferPlan) error {
	return validatePlan(plan, familyMovement)
}
