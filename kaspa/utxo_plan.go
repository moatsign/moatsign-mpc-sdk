package kaspa

import (
	"fmt"
	"strings"
)

// PlanSchemaName identifies native UTXO plans.
const PlanSchemaName = "kaspa_utxo_v1"

// PlanSchemaVersion is the supported UTXO plan version.
const PlanSchemaVersion = 1

// PlanSchemeKaspaUTXO identifies the Kaspa UTXO transaction scheme.
const PlanSchemeKaspaUTXO = "kaspa_utxo"

// PlanSighashAll is the only supported sighash mode.
const PlanSighashAll = "all"

// UTXOInput describes a previous output valued in sompi.
type UTXOInput struct {
	TxID               string `json:"txid"`
	Index              uint32 `json:"index"`
	ValueSompi         int64  `json:"value_sompi"`
	SourceAddress      string `json:"source_address"`
	ScriptPublicKeyHex string `json:"script_public_key_hex"`
	BlockDAAScore      uint64 `json:"block_daa_score"`
	Path               string `json:"path,omitempty"`
}

// UTXOPlan binds native payment inputs, outputs, fees, and network for signing.
type UTXOPlan struct {
	Schema             string      `json:"schema"`
	SchemaVersion      int         `json:"schema_version,omitempty"`
	Network            string      `json:"network"`
	Inputs             []UTXOInput `json:"inputs"`
	Sighash            string      `json:"sighash,omitempty"`
	RecipientAddress   string      `json:"recipient_address"`
	ChangeAddress      string      `json:"change_address"`
	TargetSompi        int64       `json:"target_sompi"`
	ChangeSompi        int64       `json:"change_sompi"`
	FeeSompi           int64       `json:"fee_sompi,omitempty"`
	MassBudget         int64       `json:"mass_budget"`
	ReplacesPlanDigest string      `json:"replaces_plan_digest,omitempty"`
}

// SignedUTXOTransaction contains submission JSON and the transaction ID.
type SignedUTXOTransaction struct {
	SubmitJSON  string
	TxID        string
	InputSompi  int64
	OutputSompi int64
	FeeSompi    int64
}

// UTXONetworkForCode maps supported RPC profile codes to plan networks.
func UTXONetworkForCode(networkCode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(networkCode)) {
	case "kaspa_tn10", "kaspa_testnet_10":
		return "testnet", nil
	case "kaspa_mainnet":
		return "mainnet", nil
	default:
		return "", fmt.Errorf("kaspa: unsupported network code")
	}
}

func planNetworkPrefix(network string) (string, error) {
	switch strings.TrimSpace(network) {
	case "mainnet":
		return PrefixMainnet, nil
	case "testnet":
		return PrefixTestnet, nil
	default:
		return "", fmt.Errorf("kaspa: unsupported plan network %q", network)
	}
}
