package ckb

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
)

const planFieldCKBPlan = "ckb_tx_plan"

// ValidatePlan checks the supported cell-plan structure and value ranges offline.
func ValidatePlan(plan CellPlan) error {
	if plan.Schema != PlanSchemaName {
		return fmt.Errorf("ckb plan: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != PlanSchemaVersion {
		return fmt.Errorf("ckb plan: unsupported schema_version %d", plan.SchemaVersion)
	}
	if err := validatePlanNetworkAddress(plan.Network, plan.RecipientAddress); err != nil {
		return err
	}
	if err := validatePlanNetworkAddress(plan.Network, plan.ChangeAddress); err != nil {
		return err
	}
	if strings.EqualFold(plan.RecipientAddress, plan.ChangeAddress) {
		return fmt.Errorf("ckb plan: recipient and change must differ")
	}
	target, err := parsePositiveShannon(plan.TargetShannon)
	if err != nil {
		return fmt.Errorf("ckb plan: target_shannon: %w", err)
	}
	change, err := parseNonNegativeShannon(plan.ChangeShannon)
	if err != nil {
		return fmt.Errorf("ckb plan: change_shannon: %w", err)
	}
	if target < MinCellCapacityShannon {
		return fmt.Errorf("ckb plan: target below min cell capacity")
	}
	if change > 0 && change < MinCellCapacityShannon {
		return fmt.Errorf("ckb plan: change below min cell capacity")
	}
	if len(plan.Inputs) == 0 {
		return fmt.Errorf("ckb plan: inputs required")
	}
	seen := map[string]struct{}{}
	inputSum := big.NewInt(0)
	for _, in := range plan.Inputs {
		if !isLowerHexTxHash(in.TxHash) {
			return fmt.Errorf("ckb plan: input tx_hash must be 32-byte lower hex")
		}
		cap, err := parsePositiveShannon(in.CapacityShannon)
		if err != nil {
			return fmt.Errorf("ckb plan: input capacity: %w", err)
		}
		if err := validatePlanNetworkAddress(plan.Network, in.SourceAddress); err != nil {
			return err
		}
		if err := validateLockFields(in); err != nil {
			return err
		}
		key := strings.ToLower(in.TxHash) + ":" + fmt.Sprintf("%d", in.Index)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("ckb plan: duplicate input outpoint")
		}
		seen[key] = struct{}{}
		inputSum.Add(inputSum, big.NewInt(cap))
	}
	fee := int64(0)
	if strings.TrimSpace(plan.FeeShannon) != "" {
		fee, err = parseNonNegativeShannon(plan.FeeShannon)
		if err != nil {
			return fmt.Errorf("ckb plan: fee_shannon: %w", err)
		}
		want, err := ActualFeeShannon(inputSum.Int64(), target+change)
		if err != nil {
			return err
		}
		if fee != want {
			return fmt.Errorf("ckb plan: fee_shannon mismatch")
		}
	}
	outSum := target + change
	if inputSum.Cmp(big.NewInt(outSum)) < 0 {
		return fmt.Errorf("ckb plan: outputs exceed inputs")
	}
	if plan.ReplacesPlanDigest != "" && !isLowerHexDigest(plan.ReplacesPlanDigest) {
		return fmt.Errorf("ckb plan: replaces_plan_digest must be 64 lower hex or empty")
	}
	return nil
}

func validateLockFields(in CellInput) error {
	codeHash := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(in.LockCodeHash)), "0x")
	if len(codeHash) != 64 {
		return fmt.Errorf("ckb plan: lock_code_hash must be 32-byte hex")
	}
	if _, err := hex.DecodeString(codeHash); err != nil {
		return fmt.Errorf("ckb plan: lock_code_hash invalid")
	}
	if codeHash != hex.EncodeToString(Secp256k1Blake160SighashAllTypeHash) {
		return fmt.Errorf("ckb plan: lock_code_hash is not secp256k1_blake160")
	}
	if strings.TrimSpace(in.LockHashType) != "type" {
		return fmt.Errorf("ckb plan: lock_hash_type must be type")
	}
	args := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(in.LockArgs)), "0x")
	if len(args) != 40 {
		return fmt.Errorf("ckb plan: lock_args must be 20-byte hex")
	}
	if _, err := hex.DecodeString(args); err != nil {
		return fmt.Errorf("ckb plan: lock_args invalid")
	}
	decoded, err := DecodeFullAddress(in.SourceAddress)
	if err != nil {
		return err
	}
	if hex.EncodeToString(decoded.Args) != args {
		return fmt.Errorf("ckb plan: lock_args does not match source_address")
	}
	return nil
}

func validatePlanNetworkAddress(network, addr string) error {
	hrp, err := planNetworkHRP(network)
	if err != nil {
		return err
	}
	decoded, err := DecodeFullAddress(addr)
	if err != nil {
		return err
	}
	if decoded.HRP != hrp {
		return fmt.Errorf("ckb plan: address hrp does not match network")
	}
	return ValidateAddress(addr)
}

// CanonicalPlanJSON validates and re-encodes a plan as deterministic JSON.
func CanonicalPlanJSON(raw []byte) (string, error) {
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return "", fmt.Errorf("ckb plan: canonical json: %w", err)
	}
	var plan CellPlan
	if err := json.Unmarshal([]byte(canonical), &plan); err != nil {
		return "", fmt.Errorf("ckb plan: decode: %w", err)
	}
	if err := ValidatePlan(plan); err != nil {
		return "", err
	}
	return canonical, nil
}

func parsePositiveShannon(s string) (int64, error) {
	v, err := parseNonNegativeShannon(s)
	if err != nil {
		return 0, err
	}
	if v <= 0 {
		return 0, fmt.Errorf("must be positive")
	}
	return v, nil
}

func parseNonNegativeShannon(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "0") && s != "0" {
		return 0, fmt.Errorf("invalid decimal shannon %q", s)
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid decimal shannon %q", s)
		}
	}
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok {
		return 0, fmt.Errorf("invalid decimal shannon %q", s)
	}
	if !n.IsInt64() {
		return 0, fmt.Errorf("shannon out of int64 range")
	}
	v := n.Int64()
	if v < 0 {
		return 0, fmt.Errorf("shannon negative")
	}
	return v, nil
}

func isLowerHexTxHash(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isLowerHexDigest(s string) bool {
	return isLowerHexTxHash(s)
}

func formatShannon(v int64) string {
	return fmt.Sprintf("%d", v)
}
