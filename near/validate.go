package near

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// ValidatePlan checks frozen native Transfer fields offline.
func ValidatePlan(plan TransferPlan) error {
	net := strings.TrimSpace(plan.Network)
	switch net {
	case NetworkMainnet, NetworkTestnet, NetworkLocal:
	default:
		return fmt.Errorf("near: network must be %s, %s or %s", NetworkMainnet, NetworkTestnet, NetworkLocal)
	}
	if plan.Schema != PlanSchemaName {
		return fmt.Errorf("near: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != PlanSchemaVersion {
		return fmt.Errorf("near: unsupported schema_version %d", plan.SchemaVersion)
	}
	snd := NormalizeAddress(plan.SignerID)
	rcv := NormalizeAddress(plan.ReceiverID)
	if err := ValidateAddress(snd); err != nil {
		return fmt.Errorf("near: signer_id: %w", err)
	}
	if snd != strings.TrimSpace(plan.SignerID) {
		return fmt.Errorf("near: signer_id must be normalized lowercase hex")
	}
	if err := ValidateAddress(rcv); err != nil {
		return fmt.Errorf("near: receiver_id: %w", err)
	}
	if rcv != strings.TrimSpace(plan.ReceiverID) {
		return fmt.Errorf("near: receiver_id must be normalized lowercase hex")
	}
	if snd == rcv {
		return fmt.Errorf("near: signer_id and receiver_id must differ")
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return fmt.Errorf("near: public_key: %w", err)
	}
	wantAddr, err := AddressFromPubKey(pub)
	if err != nil {
		return err
	}
	if wantAddr != snd {
		return fmt.Errorf("near: public_key does not match signer_id")
	}
	if _, err := parseUintDecimal("nonce", plan.Nonce); err != nil {
		return err
	}
	if _, err := DecodeBase58Hash32(plan.BlockHash); err != nil {
		return fmt.Errorf("near: block_hash: %w", err)
	}
	if _, err := parsePositiveDecimal("amount_yocto", plan.AmountYocto); err != nil {
		return err
	}
	if strings.TrimSpace(plan.Gas) == "" {
		return fmt.Errorf("near: gas required")
	}
	if _, err := parseNonNegDecimal("gas", plan.Gas); err != nil {
		return err
	}
	if d := strings.TrimSpace(plan.ReplacesPlanDigest); d != "" {
		if len(d) != 64 {
			return fmt.Errorf("near: replaces_plan_digest must be 64 hex")
		}
		if _, err := hex.DecodeString(d); err != nil {
			return fmt.Errorf("near: replaces_plan_digest: %w", err)
		}
	}
	return nil
}

func parseUintDecimal(name, s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("near: %s required", name)
	}
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() < 0 {
		return 0, fmt.Errorf("near: %s must be non-negative decimal", name)
	}
	if !n.IsUint64() {
		return 0, fmt.Errorf("near: %s overflows uint64", name)
	}
	return n.Uint64(), nil
}

func parsePositiveDecimal(name, s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("near: %s required", name)
	}
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() <= 0 {
		return nil, fmt.Errorf("near: %s must be positive decimal", name)
	}
	return n, nil
}

func parseNonNegDecimal(name, s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() < 0 {
		return nil, fmt.Errorf("near: %s must be non-negative decimal", name)
	}
	return n, nil
}
