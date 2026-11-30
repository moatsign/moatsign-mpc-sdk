package conflux

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

)

// PlanSchemaVersion is the supported Core Space plan version.
const PlanSchemaVersion = 1

// PlanSchemaName identifies native Core Space plans.
const PlanSchemaName = PlanSchemeCoreTx

const planFieldConfluxPlan = "conflux_core_tx_plan"

// TypedPlanV1 binds a native Core Space transfer for offline signing.
// Values and gas prices use decimal drip strings; gas limits are gas units and addresses use CIP-37.
type TypedPlanV1 struct {
	Schema             string `json:"schema"`
	SchemaVersion      int    `json:"schema_version"`
	FromAddress        string `json:"from_address"`
	ToAddress          string `json:"to_address"`
	Nonce              string `json:"nonce"`
	GasPriceDrip       string `json:"gas_price_drip"`
	GasLimit           string `json:"gas_limit"`
	ValueDrip          string `json:"value_drip"`
	StorageLimit       string `json:"storage_limit"`
	EpochHeight        string `json:"epoch_height"`
	ChainID            string `json:"chain_id"`
	SigningPubKey      string `json:"signing_pub_key"` // Uncompressed public key encoded as 130 hexadecimal characters.
	ReplacesPlanDigest string `json:"replaces_plan_digest"`
	Path               string `json:"path,omitempty"`
}

// ValidatePlan checks the supported plan structure and values offline.
func ValidatePlan(plan TypedPlanV1) error {
	if plan.Schema != PlanSchemaName {
		return fmt.Errorf("conflux plan: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != PlanSchemaVersion {
		return fmt.Errorf("conflux plan: unsupported schema_version %d", plan.SchemaVersion)
	}
	from := NormalizeAddress(plan.FromAddress)
	to := NormalizeAddress(plan.ToAddress)
	if err := ValidateAddress(from); err != nil {
		return fmt.Errorf("conflux plan: from: %w", err)
	}
	if from != strings.ToLower(strings.TrimSpace(plan.FromAddress)) {
		return fmt.Errorf("conflux plan: from_address must be normalized lowercase CIP-37")
	}
	if err := ValidateAddress(to); err != nil {
		return fmt.Errorf("conflux plan: to: %w", err)
	}
	if to != strings.ToLower(strings.TrimSpace(plan.ToAddress)) {
		return fmt.Errorf("conflux plan: to_address must be normalized lowercase CIP-37")
	}
	if from == to {
		return fmt.Errorf("conflux plan: from and to must differ")
	}
	if NetworkPrefix(from) != NetworkPrefix(to) {
		return fmt.Errorf("conflux plan: from/to network prefix mismatch")
	}
	if _, err := parseUintDecimal("nonce", plan.Nonce); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("gas_price_drip", plan.GasPriceDrip); err != nil {
		return err
	}
	if _, err := parseUintDecimal("gas_limit", plan.GasLimit); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("value_drip", plan.ValueDrip); err != nil {
		return err
	}
	if _, err := parseUintDecimal("storage_limit", plan.StorageLimit); err != nil {
		return err
	}
	if _, err := parseUintDecimal("epoch_height", plan.EpochHeight); err != nil {
		return err
	}
	chainID, err := parseUintDecimal("chain_id", plan.ChainID)
	if err != nil {
		return err
	}
	wantNet := networkPrefixMain
	switch chainID {
	case NetworkIDTest:
		wantNet = networkPrefixTest
	case NetworkIDMain:
		wantNet = networkPrefixMain
	default:
		return fmt.Errorf("conflux plan: unsupported chain_id %d", chainID)
	}
	if NetworkPrefix(from) != wantNet {
		return fmt.Errorf("conflux plan: from network does not match chain_id")
	}
	pub, err := hex.DecodeString(plan.SigningPubKey)
	if err != nil || len(pub) != 65 || pub[0] != 0x04 {
		return fmt.Errorf("conflux plan: signing_pub_key must be 65-byte uncompressed hex")
	}
	if plan.SigningPubKey != strings.ToUpper(plan.SigningPubKey) {
		return fmt.Errorf("conflux plan: signing_pub_key must be uppercase hex")
	}
	derived, err := AddressFromUncompressedPubkey(pub, wantNet == networkPrefixTest)
	if err != nil {
		return err
	}
	if derived != from {
		return fmt.Errorf("conflux plan: signing_pub_key does not match from_address")
	}
	if plan.ReplacesPlanDigest != "" {
		if len(plan.ReplacesPlanDigest) != 64 {
			return fmt.Errorf("conflux plan: replaces_plan_digest must be 64 hex")
		}
		if _, err := hex.DecodeString(plan.ReplacesPlanDigest); err != nil {
			return fmt.Errorf("conflux plan: replaces_plan_digest: %w", err)
		}
	}
	return nil
}

// TxFromPlan converts a validated plan into unsigned transaction fields.
func TxFromPlan(plan TypedPlanV1) (UnsignedTx, error) {
	if err := ValidatePlan(plan); err != nil {
		return UnsignedTx{}, err
	}
	to, err := HexBytesFromCIP37(plan.ToAddress)
	if err != nil {
		return UnsignedTx{}, err
	}
	nonce, _ := parseUintDecimal("nonce", plan.Nonce)
	gasPrice, _ := parseNonNegDecimal("gas_price_drip", plan.GasPriceDrip)
	gas, _ := parseUintDecimal("gas_limit", plan.GasLimit)
	value, _ := parseNonNegDecimal("value_drip", plan.ValueDrip)
	storage, _ := parseUintDecimal("storage_limit", plan.StorageLimit)
	epoch, _ := parseUintDecimal("epoch_height", plan.EpochHeight)
	chainID, _ := parseUintDecimal("chain_id", plan.ChainID)
	return UnsignedTx{
		Nonce:        nonce,
		GasPrice:     gasPrice,
		Gas:          gas,
		To:           to,
		Value:        value,
		StorageLimit: storage,
		EpochHeight:  epoch,
		ChainID:      chainID,
		Data:         []byte{},
	}, nil
}

// CanonicalPlanJSON validates and re-encodes a plan in stable field order.
func CanonicalPlanJSON(raw []byte) (string, error) {
	var plan TypedPlanV1
	if err := json.Unmarshal(raw, &plan); err != nil {
		return "", err
	}
	if err := ValidatePlan(plan); err != nil {
		return "", err
	}
	out, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// PlanDigestFieldName returns the envelope field used to bind the plan.
func PlanDigestFieldName() string { return planFieldConfluxPlan }

// DigestPlan computes the envelope digest of canonical plan JSON.
func DigestPlan(canonicalJSON string) string {
	return digestFields(map[string]string{planFieldConfluxPlan: canonicalJSON})
}

// PlanDigest validates and computes a plan's envelope digest.
func PlanDigest(plan TypedPlanV1) (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	canonical, err := CanonicalPlanJSON(raw)
	if err != nil {
		return "", err
	}
	return DigestPlan(canonical), nil
}

// ValidateReplacement requires the same sender, recipient, nonce, value, gas limit,
// storage limit, chain ID, and public key, with a higher gas price and a matching predecessor digest.
// The epoch height may be refreshed.
func ValidateReplacement(prev, next TypedPlanV1) error {
	if err := ValidatePlan(prev); err != nil {
		return fmt.Errorf("conflux plan: previous: %w", err)
	}
	if err := ValidatePlan(next); err != nil {
		return fmt.Errorf("conflux plan: replacement: %w", err)
	}
	if strings.TrimSpace(next.ReplacesPlanDigest) == "" {
		return fmt.Errorf("conflux plan: replacement must set replaces_plan_digest")
	}
	prevDigest, err := PlanDigest(prev)
	if err != nil {
		return err
	}
	if next.ReplacesPlanDigest != prevDigest {
		return fmt.Errorf("conflux plan: replaces_plan_digest does not match previous plan")
	}
	for _, field := range []struct {
		name       string
		prev, next string
	}{
		{"from_address", prev.FromAddress, next.FromAddress},
		{"to_address", prev.ToAddress, next.ToAddress},
		{"nonce", prev.Nonce, next.Nonce},
		{"value_drip", prev.ValueDrip, next.ValueDrip},
		{"gas_limit", prev.GasLimit, next.GasLimit},
		{"storage_limit", prev.StorageLimit, next.StorageLimit},
		{"chain_id", prev.ChainID, next.ChainID},
		{"signing_pub_key", prev.SigningPubKey, next.SigningPubKey},
	} {
		if field.prev != field.next {
			return fmt.Errorf("conflux plan: replacement changes %s", field.name)
		}
	}
	prevPrice, err := parseNonNegDecimal("gas_price_drip", prev.GasPriceDrip)
	if err != nil {
		return err
	}
	nextPrice, err := parseNonNegDecimal("gas_price_drip", next.GasPriceDrip)
	if err != nil {
		return err
	}
	if nextPrice.Cmp(prevPrice) <= 0 {
		return fmt.Errorf("conflux plan: replacement must strictly increase gas_price_drip")
	}
	return nil
}

func parseUintDecimal(name, s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("conflux plan: %s required", name)
	}
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() < 0 {
		return 0, fmt.Errorf("conflux plan: %s must be non-negative decimal", name)
	}
	if !n.IsUint64() {
		return 0, fmt.Errorf("conflux plan: %s overflows uint64", name)
	}
	return n.Uint64(), nil
}

func parseNonNegDecimal(name, s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("conflux plan: %s required", name)
	}
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() < 0 {
		return nil, fmt.Errorf("conflux plan: %s must be non-negative decimal", name)
	}
	return n, nil
}
