// Package cardano implements cardano_tx_v1 frozen plans aligned with
// 02_moatsign-signer-basic/internal/chain/cardano (read-only reference).
package cardano

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
)

const (
	PlanSchemaName    = "cardano_tx_v1"
	PlanSchemaVersion = 1

	ProtocolMagicPreprod uint64 = 1
	ProtocolMagicMainnet uint64 = 764824073
)

// PlanInputV1 identifies a native ADA UTXO input.
type PlanInputV1 struct {
	TxHash        string `json:"tx_hash"`
	OutputIndex   string `json:"output_index"`
	ValueLovelace string `json:"value_lovelace"`
}

// TypedPlanV1 is the frozen native ADA spend plan.
type TypedPlanV1 struct {
	Schema           string        `json:"schema"`
	SchemaVersion    int           `json:"schema_version"`
	NetworkID        string        `json:"network_id"`
	ProtocolMagic    string        `json:"protocol_magic"`
	Inputs           []PlanInputV1 `json:"inputs"`
	RecipientAddress string        `json:"recipient_address"`
	ChangeAddress    string        `json:"change_address"`
	TargetLovelace   string        `json:"target_lovelace"`
	ChangeLovelace   string        `json:"change_lovelace"`
	FeeLovelace      string        `json:"fee_lovelace"`
	MinLovelace      string        `json:"min_lovelace"`
	TTL              string        `json:"ttl"`
	MinFeeA          string        `json:"min_fee_a"`
	MinFeeB          string        `json:"min_fee_b"`
	TxSizeBytes      string        `json:"tx_size_bytes"`
	SigningPubKey    string        `json:"signing_pub_key"`
	SpendingAddress  string        `json:"spending_address"`
	// DerivationPath is the CIP-1852 payment path for the spending key (P5-4).
	DerivationPath string `json:"derivation_path,omitempty"`
}

// ValidatePlan checks plan fields offline (no chain queries).
func ValidatePlan(plan TypedPlanV1) error {
	if plan.Schema != PlanSchemaName {
		return fmt.Errorf("cardano plan: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != PlanSchemaVersion {
		return fmt.Errorf("cardano plan: unsupported schema_version %d", plan.SchemaVersion)
	}
	netID, err := strconv.ParseUint(strings.TrimSpace(plan.NetworkID), 10, 8)
	if err != nil || (netID != uint64(icarus.NetworkIDPreprod) && netID != uint64(icarus.NetworkIDMainnet)) {
		return fmt.Errorf("cardano plan: network_id must be 0 or 1")
	}
	magic, err := strconv.ParseUint(strings.TrimSpace(plan.ProtocolMagic), 10, 64)
	if err != nil {
		return fmt.Errorf("cardano plan: protocol_magic: %v", err)
	}
	testnet := netID == uint64(icarus.NetworkIDPreprod)
	if testnet && magic != ProtocolMagicPreprod {
		return fmt.Errorf("cardano plan: preprod protocol_magic must be %d", ProtocolMagicPreprod)
	}
	if !testnet && magic != ProtocolMagicMainnet {
		return fmt.Errorf("cardano plan: mainnet protocol_magic must be %d", ProtocolMagicMainnet)
	}
	if magic == icarus.ForbiddenProtocolMagicOldTestnet {
		return fmt.Errorf("cardano plan: forbidden old testnet magic")
	}
	recipient := strings.TrimSpace(plan.RecipientAddress)
	change := strings.TrimSpace(plan.ChangeAddress)
	spending := strings.TrimSpace(plan.SpendingAddress)
	if err := icarus.ValidateEnterpriseAddress(recipient, testnet); err != nil {
		return fmt.Errorf("cardano plan: recipient: %w", err)
	}
	if err := icarus.ValidateEnterpriseAddress(change, testnet); err != nil {
		return fmt.Errorf("cardano plan: change: %w", err)
	}
	if err := icarus.ValidateEnterpriseAddress(spending, testnet); err != nil {
		return fmt.Errorf("cardano plan: spending: %w", err)
	}
	if recipient == change {
		return fmt.Errorf("cardano plan: recipient_address must differ from change_address")
	}
	if len(plan.Inputs) == 0 {
		return fmt.Errorf("cardano plan: inputs required")
	}
	seen := make(map[string]struct{}, len(plan.Inputs))
	inputSum := big.NewInt(0)
	for i, in := range plan.Inputs {
		h := strings.TrimSpace(in.TxHash)
		if len(h) != 64 {
			return fmt.Errorf("cardano plan: inputs[%d].tx_hash must be 64 hex", i)
		}
		if _, err := hex.DecodeString(h); err != nil || h != strings.ToLower(h) {
			return fmt.Errorf("cardano plan: inputs[%d].tx_hash must be lowercase hex", i)
		}
		idx, err := ParseLovelaceDecimal(fmt.Sprintf("inputs[%d].output_index", i), in.OutputIndex)
		if err != nil {
			return err
		}
		if !idx.IsUint64() {
			return fmt.Errorf("cardano plan: inputs[%d].output_index overflow", i)
		}
		val, err := ParsePositiveLovelaceDecimal(fmt.Sprintf("inputs[%d].value_lovelace", i), in.ValueLovelace)
		if err != nil {
			return err
		}
		key := h + ":" + strings.TrimSpace(in.OutputIndex)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("cardano plan: duplicate input outpoint")
		}
		seen[key] = struct{}{}
		inputSum.Add(inputSum, val)
	}
	target, err := ParsePositiveLovelaceDecimal("target_lovelace", plan.TargetLovelace)
	if err != nil {
		return err
	}
	changeAmt, err := ParseLovelaceDecimal("change_lovelace", plan.ChangeLovelace)
	if err != nil {
		return err
	}
	fee, err := ParsePositiveLovelaceDecimal("fee_lovelace", plan.FeeLovelace)
	if err != nil {
		return err
	}
	minADA, err := ParsePositiveLovelaceDecimal("min_lovelace", plan.MinLovelace)
	if err != nil {
		return err
	}
	if changeAmt.Sign() > 0 && changeAmt.Cmp(minADA) < 0 {
		return fmt.Errorf("cardano plan: change_lovelace below min_lovelace")
	}
	if target.Cmp(minADA) < 0 {
		return fmt.Errorf("cardano plan: target_lovelace below min_lovelace")
	}
	if _, err := ParsePositiveLovelaceDecimal("ttl", plan.TTL); err != nil {
		return err
	}
	minFeeA, err := ParseLovelaceDecimal("min_fee_a", plan.MinFeeA)
	if err != nil {
		return err
	}
	minFeeB, err := ParseLovelaceDecimal("min_fee_b", plan.MinFeeB)
	if err != nil {
		return err
	}
	size, err := ParsePositiveLovelaceDecimal("tx_size_bytes", plan.TxSizeBytes)
	if err != nil {
		return err
	}
	if !minFeeA.IsUint64() || !minFeeB.IsUint64() || !size.IsUint64() {
		return fmt.Errorf("cardano plan: fee params overflow")
	}
	expectedFee, err := FeeLovelace(minFeeA.Uint64(), minFeeB.Uint64(), size.Uint64())
	if err != nil {
		return err
	}
	if fee.Cmp(expectedFee) != 0 {
		return fmt.Errorf("cardano plan: fee_lovelace must equal min_fee_a*size+min_fee_b (got %s want %s)", fee, expectedFee)
	}
	outSum := new(big.Int).Add(target, changeAmt)
	outSum.Add(outSum, fee)
	if inputSum.Cmp(outSum) != 0 {
		return fmt.Errorf("cardano plan: inputs sum must equal target+change+fee")
	}
	pub, err := hex.DecodeString(strings.TrimSpace(plan.SigningPubKey))
	if err != nil || len(pub) != 32 || plan.SigningPubKey != strings.ToLower(plan.SigningPubKey) {
		return fmt.Errorf("cardano plan: signing_pub_key must be 32-byte lowercase hex")
	}
	derived, err := icarus.EnterpriseAddressFromPaymentPub(pub, testnet)
	if err != nil {
		return err
	}
	if derived != spending {
		return fmt.Errorf("cardano plan: signing_pub_key does not match spending_address")
	}
	return nil
}

// MarshalPlan returns deterministic JSON for chainplan bodies.
func MarshalPlan(plan TypedPlanV1) ([]byte, error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, err
	}
	return json.Marshal(plan)
}

// UnmarshalPlan decodes and validates a plan body.
func UnmarshalPlan(raw []byte) (TypedPlanV1, error) {
	var plan TypedPlanV1
	if err := json.Unmarshal(raw, &plan); err != nil {
		return TypedPlanV1{}, fmt.Errorf("cardano plan: decode: %w", err)
	}
	if err := ValidatePlan(plan); err != nil {
		return TypedPlanV1{}, err
	}
	return plan, nil
}
