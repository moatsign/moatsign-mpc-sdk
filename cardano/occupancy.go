package cardano

import (
	"fmt"
	"strings"
)

const OccupancyKeyPrefix = "cardano.outpoint"

// OccupancyKey returns the stable outpoint key: cardano.outpoint={tx_hash}:{output_index}.
// tx_hash must already be lowercase hex (ValidatePlan enforces this).
func OccupancyKey(txHash string, outputIndex string) (string, error) {
	h := strings.TrimSpace(txHash)
	idx := strings.TrimSpace(outputIndex)
	if len(h) != 64 || h != strings.ToLower(h) {
		return "", fmt.Errorf("cardano occupancy: tx_hash must be 64-char lowercase hex")
	}
	if idx == "" {
		return "", fmt.Errorf("cardano occupancy: output_index required")
	}
	return OccupancyKeyPrefix + "=" + h + ":" + idx, nil
}

// OccupancyKeysFromPlan returns one occupancy key per input outpoint.
func OccupancyKeysFromPlan(plan TypedPlanV1) ([]string, error) {
	keys := make([]string, 0, len(plan.Inputs))
	seen := make(map[string]struct{}, len(plan.Inputs))
	for i, in := range plan.Inputs {
		k, err := OccupancyKey(in.TxHash, in.OutputIndex)
		if err != nil {
			return nil, fmt.Errorf("inputs[%d]: %w", i, err)
		}
		if _, ok := seen[k]; ok {
			return nil, fmt.Errorf("cardano occupancy: overlapping outpoint %s", k)
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	return keys, nil
}

// DetectOccupancyOverlap returns the first key that appears in both a and b, or "".
func DetectOccupancyOverlap(a, b []string) string {
	set := make(map[string]struct{}, len(a))
	for _, k := range a {
		set[k] = struct{}{}
	}
	for _, k := range b {
		if _, ok := set[k]; ok {
			return k
		}
	}
	return ""
}
