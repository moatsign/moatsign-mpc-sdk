package filecoin

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

)

// PlanSchemaVersion is the supported native-message plan version.
const PlanSchemaVersion = 1

// PlanSchemaName identifies native-message plans.
const PlanSchemaName = "filecoin_message_v1"

const planFieldFilecoinPlan = "filecoin_message_plan"

// TypedPlanV1 binds a native MethodSend transfer for offline signing.
// Value and gas prices are decimal attoFIL strings; GasLimit is in gas units. Params are empty.
type TypedPlanV1 struct {
	Schema             string `json:"schema"`
	SchemaVersion      int    `json:"schema_version"`
	FromAddress        string `json:"from_address"`
	ToAddress          string `json:"to_address"`
	Nonce              string `json:"nonce"`
	ValueAttoFIL       string `json:"value_attofil"`
	GasLimit           string `json:"gas_limit"`
	GasFeeCapAttoFIL   string `json:"gas_fee_cap_attofil"`
	GasPremiumAttoFIL  string `json:"gas_premium_attofil"`
	SigningPubKey      string `json:"signing_pub_key"` // Uncompressed public key encoded as 130 hexadecimal characters.
	ReplacesPlanDigest string `json:"replaces_plan_digest"`
	Path               string `json:"path,omitempty"`
}

// ValidatePlan checks native-message plan structure and values offline.
func ValidatePlan(plan TypedPlanV1) error {
	if plan.Schema != PlanSchemaName {
		return fmt.Errorf("filecoin plan: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != PlanSchemaVersion {
		return fmt.Errorf("filecoin plan: unsupported schema_version %d", plan.SchemaVersion)
	}
	from := NormalizeAddress(plan.FromAddress)
	to := NormalizeAddress(plan.ToAddress)
	if err := ValidateAddress(from); err != nil {
		return fmt.Errorf("filecoin plan: from: %w", err)
	}
	if from != strings.ToLower(strings.TrimSpace(plan.FromAddress)) {
		return fmt.Errorf("filecoin plan: from_address must be normalized lowercase")
	}
	if err := ValidateAddress(to); err != nil {
		return fmt.Errorf("filecoin plan: to: %w", err)
	}
	if to != strings.ToLower(strings.TrimSpace(plan.ToAddress)) {
		return fmt.Errorf("filecoin plan: to_address must be normalized lowercase")
	}
	if from == to {
		return fmt.Errorf("filecoin plan: from and to must differ")
	}
	if NetworkPrefix(from) != NetworkPrefix(to) {
		return fmt.Errorf("filecoin plan: from/to network prefix mismatch")
	}
	if _, err := parseUintDecimal("nonce", plan.Nonce); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("value_attofil", plan.ValueAttoFIL); err != nil {
		return err
	}
	if _, err := parseInt64Decimal("gas_limit", plan.GasLimit); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("gas_fee_cap_attofil", plan.GasFeeCapAttoFIL); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("gas_premium_attofil", plan.GasPremiumAttoFIL); err != nil {
		return err
	}
	pub, err := hex.DecodeString(plan.SigningPubKey)
	if err != nil || len(pub) != 65 || pub[0] != 0x04 {
		return fmt.Errorf("filecoin plan: signing_pub_key must be 65-byte uncompressed hex")
	}
	if strings.ToUpper(plan.SigningPubKey) != plan.SigningPubKey {
		return fmt.Errorf("filecoin plan: signing_pub_key must be uppercase hex")
	}
	testnet := NetworkPrefix(from) == "t"
	derived, err := F1AddressFromUncompressedPubkey(pub, testnet)
	if err != nil {
		return err
	}
	if !RobustF1Equal(derived, from) {
		return fmt.Errorf("filecoin plan: signing_pub_key does not match from_address")
	}
	if d := strings.TrimSpace(plan.ReplacesPlanDigest); d != "" {
		if len(d) != 64 {
			return fmt.Errorf("filecoin plan: replaces_plan_digest must be 64 hex")
		}
		if _, err := hex.DecodeString(d); err != nil {
			return fmt.Errorf("filecoin plan: replaces_plan_digest: %w", err)
		}
	}
	return nil
}

// marshalCanonicalPlan encodes plan fields in stable JSON order.
func marshalCanonicalPlan(plan TypedPlanV1) ([]byte, error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, err
	}
	type ordered struct {
		Schema             string `json:"schema"`
		SchemaVersion      int    `json:"schema_version"`
		FromAddress        string `json:"from_address"`
		ToAddress          string `json:"to_address"`
		Nonce              string `json:"nonce"`
		ValueAttoFIL       string `json:"value_attofil"`
		GasLimit           string `json:"gas_limit"`
		GasFeeCapAttoFIL   string `json:"gas_fee_cap_attofil"`
		GasPremiumAttoFIL  string `json:"gas_premium_attofil"`
		SigningPubKey      string `json:"signing_pub_key"`
		ReplacesPlanDigest string `json:"replaces_plan_digest"`
	}
	return json.Marshal(ordered{
		Schema: plan.Schema, SchemaVersion: plan.SchemaVersion,
		FromAddress: plan.FromAddress, ToAddress: plan.ToAddress,
		Nonce: plan.Nonce, ValueAttoFIL: plan.ValueAttoFIL, GasLimit: plan.GasLimit,
		GasFeeCapAttoFIL: plan.GasFeeCapAttoFIL, GasPremiumAttoFIL: plan.GasPremiumAttoFIL,
		SigningPubKey: plan.SigningPubKey, ReplacesPlanDigest: plan.ReplacesPlanDigest,
	})
}

// CanonicalPlanJSON validates and re-encodes a native-message plan deterministically.
func CanonicalPlanJSON(raw []byte) (string, error) {
	var plan TypedPlanV1
	if err := json.Unmarshal(raw, &plan); err != nil {
		return "", fmt.Errorf("filecoin plan: decode: %w", err)
	}
	ordered, err := marshalCanonicalPlan(plan)
	if err != nil {
		return "", err
	}
	return string(ordered), nil
}

// PlanDigest computes the envelope digest of a validated plan.
func PlanDigest(plan TypedPlanV1) (string, error) {
	raw, err := marshalCanonicalPlan(plan)
	if err != nil {
		return "", err
	}
	return digestFields(map[string]string{planFieldFilecoinPlan: string(raw)}), nil
}

// ValidateReplacement preserves sender, recipient, nonce, value, gas limit, and public key.
// Both gas fee cap and premium must increase, and the predecessor digest must match.
func ValidateReplacement(prev, next TypedPlanV1) error {
	if err := ValidatePlan(prev); err != nil {
		return fmt.Errorf("filecoin plan: previous: %w", err)
	}
	if err := ValidatePlan(next); err != nil {
		return fmt.Errorf("filecoin plan: replacement: %w", err)
	}
	if strings.TrimSpace(next.ReplacesPlanDigest) == "" {
		return fmt.Errorf("filecoin plan: replacement must set replaces_plan_digest")
	}
	prevDigest, err := PlanDigest(prev)
	if err != nil {
		return err
	}
	if next.ReplacesPlanDigest != prevDigest {
		return fmt.Errorf("filecoin plan: replaces_plan_digest does not match previous plan")
	}
	for _, field := range []struct {
		name       string
		prev, next string
	}{
		{"from_address", prev.FromAddress, next.FromAddress},
		{"to_address", prev.ToAddress, next.ToAddress},
		{"nonce", prev.Nonce, next.Nonce},
		{"value_attofil", prev.ValueAttoFIL, next.ValueAttoFIL},
		{"gas_limit", prev.GasLimit, next.GasLimit},
		{"signing_pub_key", prev.SigningPubKey, next.SigningPubKey},
	} {
		if field.prev != field.next {
			return fmt.Errorf("filecoin plan: replacement changes %s", field.name)
		}
	}
	prevCap, err := parseNonNegDecimal("gas_fee_cap_attofil", prev.GasFeeCapAttoFIL)
	if err != nil {
		return err
	}
	nextCap, err := parseNonNegDecimal("gas_fee_cap_attofil", next.GasFeeCapAttoFIL)
	if err != nil {
		return err
	}
	if nextCap.Cmp(prevCap) <= 0 {
		return fmt.Errorf("filecoin plan: replacement must strictly increase gas_fee_cap_attofil")
	}
	prevPrem, err := parseNonNegDecimal("gas_premium_attofil", prev.GasPremiumAttoFIL)
	if err != nil {
		return err
	}
	nextPrem, err := parseNonNegDecimal("gas_premium_attofil", next.GasPremiumAttoFIL)
	if err != nil {
		return err
	}
	if nextPrem.Cmp(prevPrem) <= 0 {
		return fmt.Errorf("filecoin plan: replacement must strictly increase gas_premium_attofil")
	}
	return nil
}

// MessageFromPlan converts a validated plan into unsigned message fields.
func MessageFromPlan(plan TypedPlanV1) (UnsignedMessage, error) {
	if err := ValidatePlan(plan); err != nil {
		return UnsignedMessage{}, err
	}
	nonce, _ := parseUintDecimal("nonce", plan.Nonce)
	value, _ := parseNonNegDecimal("value_attofil", plan.ValueAttoFIL)
	limit, _ := parseInt64Decimal("gas_limit", plan.GasLimit)
	feeCap, _ := parseNonNegDecimal("gas_fee_cap_attofil", plan.GasFeeCapAttoFIL)
	premium, _ := parseNonNegDecimal("gas_premium_attofil", plan.GasPremiumAttoFIL)
	return UnsignedMessage{
		Version: 0, To: plan.ToAddress, From: plan.FromAddress,
		Nonce: nonce, Value: value, GasLimit: limit,
		GasFeeCap: feeCap, GasPremium: premium, Method: MethodSend,
	}, nil
}

func parseUintDecimal(name, s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("filecoin plan: %s required", name)
	}
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() < 0 || !n.IsUint64() {
		return 0, fmt.Errorf("filecoin plan: invalid %s", name)
	}
	return n.Uint64(), nil
}

func parseInt64Decimal(name, s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("filecoin plan: %s required", name)
	}
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || !n.IsInt64() {
		return 0, fmt.Errorf("filecoin plan: invalid %s", name)
	}
	return n.Int64(), nil
}

func parseNonNegDecimal(name, s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("filecoin plan: %s required", name)
	}
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() < 0 {
		return nil, fmt.Errorf("filecoin plan: invalid %s", name)
	}
	return n, nil
}
