package ckb

import (
	"fmt"
	"strings"
)

// PlanSchemaName identifies native cell plans.
const PlanSchemaName = PlanSchemeSecpBlake160

// PlanSchemaVersion is the supported cell-plan version.
const PlanSchemaVersion = 1

// MinCellCapacityShannon is the minimum capacity for an empty native cell with the supported lock.
const MinCellCapacityShannon int64 = 61_0000_0000

// CellInput describes a previous cell, with capacity encoded as decimal Shannon.
type CellInput struct {
	TxHash          string `json:"tx_hash"`
	Index           uint32 `json:"index"`
	CapacityShannon string `json:"capacity_shannon"`
	SourceAddress   string `json:"source_address"`
	LockCodeHash    string `json:"lock_code_hash"`
	LockHashType    string `json:"lock_hash_type"`
	LockArgs        string `json:"lock_args"`
	Path            string `json:"path,omitempty"`
}

// CellPlan binds native cell inputs, outputs, and fees for offline signing.
// Amounts are decimal Shannon strings; the network is pudge or mainnet.
type CellPlan struct {
	Schema             string      `json:"schema"`
	SchemaVersion      int         `json:"schema_version,omitempty"`
	Network            string      `json:"network"`
	Inputs             []CellInput `json:"inputs"`
	RecipientAddress   string      `json:"recipient_address"`
	ChangeAddress      string      `json:"change_address"`
	TargetShannon      string      `json:"target_shannon"`
	ChangeShannon      string      `json:"change_shannon"`
	FeeShannon         string      `json:"fee_shannon,omitempty"`
	ReplacesPlanDigest string      `json:"replaces_plan_digest,omitempty"`
}

// SignedCellTransaction contains the send_transaction JSON and transaction hash.
type SignedCellTransaction struct {
	SubmitJSON string
	TxHash     string
}

// CellNetworkForCode maps a supported RPC profile code to its plan network.
func CellNetworkForCode(networkCode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(networkCode)) {
	case "ckb_pudge", "ckb_testnet":
		return "pudge", nil
	case "ckb_mainnet":
		return "mainnet", nil
	default:
		return "", fmt.Errorf("ckb: unsupported network code")
	}
}

func planNetworkHRP(network string) (string, error) {
	switch strings.TrimSpace(network) {
	case "mainnet":
		return HRPMainnet, nil
	case "pudge":
		return HRPTestnet, nil
	default:
		return "", fmt.Errorf("ckb: unsupported plan network %q", network)
	}
}
