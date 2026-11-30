package kaspa

import (
	"encoding/json"
	"fmt"
	"strings"
)

// PlanDigest canonicalizes a plan and hashes its kaspa_tx_plan envelope field.
func PlanDigest(raw []byte) (string, error) {
	canonical, err := CanonicalPlanJSON(raw)
	if err != nil {
		return "", err
	}
	return digestFields(map[string]string{planFieldKaspaPlan: canonical}), nil
}

// PlanDigestOf computes a UTXO plan's envelope digest.
func PlanDigestOf(plan UTXOPlan) (string, error) {
	if err := ValidatePlan(plan); err != nil {
		return "", err
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return PlanDigest(raw)
}

// ValidateReplacement requires identical inputs and a strictly higher fee.
func ValidateReplacement(prev, next UTXOPlan) error {
	if err := ValidatePlan(prev); err != nil {
		return fmt.Errorf("kaspa plan: previous: %w", err)
	}
	if err := ValidatePlan(next); err != nil {
		return fmt.Errorf("kaspa plan: replacement: %w", err)
	}
	if next.ReplacesPlanDigest == "" {
		return fmt.Errorf("kaspa plan: replacement must set replaces_plan_digest")
	}
	prevDigest, err := PlanDigestOf(prev)
	if err != nil {
		return err
	}
	if next.ReplacesPlanDigest != prevDigest {
		return fmt.Errorf("kaspa plan: replaces_plan_digest mismatch")
	}
	for _, field := range []struct{ name, a, b string }{
		{"network", prev.Network, next.Network},
		{"recipient", prev.RecipientAddress, next.RecipientAddress},
		{"change", prev.ChangeAddress, next.ChangeAddress},
		{"sighash", prev.Sighash, next.Sighash},
	} {
		if strings.TrimSpace(field.a) != strings.TrimSpace(field.b) {
			return fmt.Errorf("kaspa plan: replacement changes %s", field.name)
		}
	}
	if prev.TargetSompi != next.TargetSompi {
		return fmt.Errorf("kaspa plan: replacement changes target_sompi")
	}
	nextInputs := map[string]int64{}
	for _, in := range next.Inputs {
		nextInputs[outpointKey(in)] = in.ValueSompi
	}
	for _, in := range prev.Inputs {
		v, ok := nextInputs[outpointKey(in)]
		if !ok || v != in.ValueSompi {
			return fmt.Errorf("kaspa plan: replacement changes authorized inputs")
		}
	}
	if next.ChangeSompi > prev.ChangeSompi {
		return fmt.Errorf("kaspa plan: replacement must not increase change")
	}
	prevFee := prev.FeeSompi
	nextFee := next.FeeSompi
	if nextFee <= prevFee {
		return fmt.Errorf("kaspa plan: replacement must strictly increase fee")
	}
	return nil
}

func outpointKey(in UTXOInput) string {
	return strings.ToLower(strings.TrimSpace(in.TxID)) + ":" + fmt.Sprintf("%d", in.Index)
}
