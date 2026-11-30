package ckb

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// PlanDigest canonicalizes the plan and hashes its ckb_tx_plan envelope field.
func PlanDigest(raw []byte) (string, error) {
	canonical, err := CanonicalPlanJSON(raw)
	if err != nil {
		return "", err
	}
	return digestFields(map[string]string{planFieldCKBPlan: canonical}), nil
}

// PlanDigestOf computes the envelope digest of a cell plan.
func PlanDigestOf(plan CellPlan) (string, error) {
	if err := ValidatePlan(plan); err != nil {
		return "", err
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return PlanDigest(raw)
}

// CellCandidate describes an available cell in a selection snapshot.
type CellCandidate struct {
	ID              string
	TxHash          string
	Index           uint32
	CapacityShannon int64
	Address         string
	LockCodeHash    string
	LockHashType    string
	LockArgs        string
	Status          string
}

// BuildTransferPlan selects cells by descending capacity and fixes payment, change, and fee.
// Zero change produces no change cell; the payment must meet the minimum cell capacity.
func BuildTransferPlan(
	candidates []CellCandidate,
	targetShannon, feeShannon int64,
	recipient, change string,
) (CellPlan, error) {
	if targetShannon < MinCellCapacityShannon {
		return CellPlan{}, fmt.Errorf("ckb: target below min cell capacity")
	}
	if feeShannon < 0 {
		return CellPlan{}, fmt.Errorf("ckb: fee must be non-negative")
	}
	need := targetShannon + feeShannon
	sorted := append([]CellCandidate(nil), candidates...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].CapacityShannon > sorted[j].CapacityShannon
	})
	var selected []CellCandidate
	var sum int64
	for _, c := range sorted {
		if strings.TrimSpace(c.Status) != "" && c.Status != "available" {
			continue
		}
		if c.CapacityShannon <= 0 {
			continue
		}
		selected = append(selected, c)
		sum += c.CapacityShannon
		if sum >= need {
			break
		}
	}
	if sum < need {
		return CellPlan{}, fmt.Errorf("ckb: insufficient capacity for target+fee")
	}
	changeShannon := sum - need
	if changeShannon > 0 && changeShannon < MinCellCapacityShannon {
		// Add subminimum change to the fee rather than creating an invalid change cell.
		feeShannon += changeShannon
		changeShannon = 0
	}
	inputs := make([]CellInput, 0, len(selected))
	for _, c := range selected {
		lockCode := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c.LockCodeHash)), "0x")
		lockArgs := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c.LockArgs)), "0x")
		if lockCode == "" || lockArgs == "" {
			decoded, err := DecodeFullAddress(c.Address)
			if err != nil {
				return CellPlan{}, err
			}
			lockCode = hex.EncodeToString(decoded.CodeHash)
			lockArgs = hex.EncodeToString(decoded.Args)
		}
		inputs = append(inputs, CellInput{
			TxHash: strings.ToLower(strings.TrimSpace(c.TxHash)), Index: c.Index,
			CapacityShannon: formatShannon(c.CapacityShannon), SourceAddress: c.Address,
			LockCodeHash: lockCode, LockHashType: "type", LockArgs: lockArgs,
		})
	}
	return CellPlan{
		Schema: PlanSchemaName, SchemaVersion: PlanSchemaVersion,
		Inputs: inputs, RecipientAddress: recipient, ChangeAddress: change,
		TargetShannon: formatShannon(targetShannon), ChangeShannon: formatShannon(changeShannon),
		FeeShannon: formatShannon(feeShannon),
	}, nil
}

// ValidateReplacement requires identical inputs, a higher fee, and no increase in change.
func ValidateReplacement(prev, next CellPlan) error {
	if err := ValidatePlan(prev); err != nil {
		return fmt.Errorf("ckb plan: previous: %w", err)
	}
	if err := ValidatePlan(next); err != nil {
		return fmt.Errorf("ckb plan: replacement: %w", err)
	}
	if next.ReplacesPlanDigest == "" {
		return fmt.Errorf("ckb plan: replacement must set replaces_plan_digest")
	}
	prevDigest, err := PlanDigestOf(prev)
	if err != nil {
		return err
	}
	if next.ReplacesPlanDigest != prevDigest {
		return fmt.Errorf("ckb plan: replaces_plan_digest mismatch")
	}
	for _, field := range []struct{ name, a, b string }{
		{"network", prev.Network, next.Network},
		{"recipient", prev.RecipientAddress, next.RecipientAddress},
		{"change", prev.ChangeAddress, next.ChangeAddress},
		{"target", prev.TargetShannon, next.TargetShannon},
	} {
		if strings.TrimSpace(field.a) != strings.TrimSpace(field.b) {
			return fmt.Errorf("ckb plan: replacement changes %s", field.name)
		}
	}
	nextInputs := map[string]string{}
	for _, in := range next.Inputs {
		nextInputs[outpointKey(in)] = in.CapacityShannon
	}
	for _, in := range prev.Inputs {
		v, ok := nextInputs[outpointKey(in)]
		if !ok || v != in.CapacityShannon {
			return fmt.Errorf("ckb plan: replacement changes authorized inputs")
		}
	}
	prevChange, _ := parseNonNegativeShannon(prev.ChangeShannon)
	nextChange, _ := parseNonNegativeShannon(next.ChangeShannon)
	if nextChange > prevChange {
		return fmt.Errorf("ckb plan: replacement must not increase change")
	}
	prevFee, _ := parseNonNegativeShannon(prev.FeeShannon)
	nextFee, _ := parseNonNegativeShannon(next.FeeShannon)
	if nextFee <= prevFee {
		return fmt.Errorf("ckb plan: replacement must strictly increase fee")
	}
	return nil
}

func outpointKey(in CellInput) string {
	return strings.ToLower(strings.TrimSpace(in.TxHash)) + ":" + fmt.Sprintf("%d", in.Index)
}
