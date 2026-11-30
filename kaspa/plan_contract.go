package kaspa

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

const planFieldKaspaPlan = "kaspa_tx_plan"

// ValidatePlan checks the supported UTXO plan structure and value ranges.
func ValidatePlan(plan UTXOPlan) error {
	if plan.Schema != PlanSchemaName {
		return fmt.Errorf("kaspa plan: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != PlanSchemaVersion {
		return fmt.Errorf("kaspa plan: unsupported schema_version %d", plan.SchemaVersion)
	}
	if plan.Sighash != PlanSighashAll {
		return fmt.Errorf("kaspa plan: sighash must be %q", PlanSighashAll)
	}
	if plan.MassBudget <= 0 {
		return fmt.Errorf("kaspa plan: mass_budget must be positive")
	}
	if err := ValidateAddressForNetwork(plan.Network, plan.RecipientAddress); err != nil {
		return err
	}
	if err := ValidateAddressForNetwork(plan.Network, plan.ChangeAddress); err != nil {
		return err
	}
	if strings.EqualFold(plan.RecipientAddress, plan.ChangeAddress) {
		return fmt.Errorf("kaspa plan: recipient and change must differ")
	}
	if plan.TargetSompi <= 0 || plan.ChangeSompi < 0 {
		return fmt.Errorf("kaspa plan: invalid output amounts")
	}
	seen := map[string]struct{}{}
	var inputSompi int64
	for _, in := range plan.Inputs {
		if !isLowerHexTxID(in.TxID) {
			return fmt.Errorf("kaspa plan: input txid must be 32-byte lower hex")
		}
		if in.ValueSompi <= 0 {
			return fmt.Errorf("kaspa plan: input value must be positive")
		}
		if err := ValidateAddressForNetwork(plan.Network, in.SourceAddress); err != nil {
			return err
		}
		if _, err := hex.DecodeString(in.ScriptPublicKeyHex); err != nil {
			return fmt.Errorf("kaspa plan: script_public_key_hex invalid")
		}
		key := strings.ToLower(in.TxID) + ":" + fmt.Sprintf("%d", in.Index)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("kaspa plan: duplicate input outpoint")
		}
		seen[key] = struct{}{}
		inputSompi += in.ValueSompi
	}
	if plan.FeeSompi != 0 {
		fee, err := ActualFeeSompi(inputSompi, plan.TargetSompi+plan.ChangeSompi)
		if err != nil {
			return err
		}
		if plan.FeeSompi != fee {
			return fmt.Errorf("kaspa plan: fee_sompi mismatch")
		}
		if plan.FeeSompi != plan.MassBudget {
			return fmt.Errorf("kaspa plan: policy_only fee must equal mass_budget")
		}
	}
	if inputSompi < plan.TargetSompi+plan.ChangeSompi {
		return fmt.Errorf("kaspa plan: outputs exceed inputs")
	}
	if plan.ReplacesPlanDigest != "" && !isLowerHexDigest(plan.ReplacesPlanDigest) {
		return fmt.Errorf("kaspa plan: replaces_plan_digest must be 64 lower hex or empty")
	}
	if _, _, err := transactionFromPlan(plan); err != nil {
		return err
	}
	return nil
}

// ValidateAddressForNetwork checks the network prefix and supported ECDSA address format.
func ValidateAddressForNetwork(network, addr string) error {
	prefix, err := planNetworkPrefix(network)
	if err != nil {
		return err
	}
	got, _, _, err := decodeBech32(addr)
	if err != nil {
		return err
	}
	if got != prefix {
		return fmt.Errorf("kaspa: address prefix does not match network")
	}
	return ValidateAddress(addr)
}

// CanonicalPlanJSON validates and re-encodes a UTXO plan deterministically.
func CanonicalPlanJSON(raw []byte) (string, error) {
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return "", fmt.Errorf("kaspa plan: canonical json: %w", err)
	}
	var plan UTXOPlan
	if err := json.Unmarshal([]byte(canonical), &plan); err != nil {
		return "", fmt.Errorf("kaspa plan: decode: %w", err)
	}
	if err := ValidatePlan(plan); err != nil {
		return "", err
	}
	return canonical, nil
}

func isLowerHexTxID(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isLowerHexDigest(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
