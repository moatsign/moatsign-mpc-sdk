package cardano

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// BroadcastSource labels the submit environment (STATUS must match).
const (
	BroadcastSourcePreprod   = "preprod"
	BroadcastSourceLocalNode = "local-node"
	BroadcastSourceLocalSim  = "local-sim"
)

// BroadcastReceipt is the hard closeout evidence for P5-4 (tx id + node reply).
type BroadcastReceipt struct {
	TxID      string          `json:"tx_id"`
	Network   string          `json:"network"`
	Source    string          `json:"source"` // preprod | local-node | local-sim
	Submitted string          `json:"submitted_at"`
	TxSize    int             `json:"tx_size_bytes"`
	BodyHash  string          `json:"body_hash"`
	Note      string          `json:"note"`
	NodeReply json.RawMessage `json:"node_reply"`
}

// LocalSimSubmitter accepts assembled Conway CBOR and returns a lab receipt.
// This is NOT preprod and NOT mainnet. STATUS must declare source=local-sim.
type LocalSimSubmitter struct {
	Network string // e.g. "preprod" for BindNetwork label consistency in lab
}

// SubmitAccepted records a successful local accept (simulates cardano-node submit).
func (s LocalSimSubmitter) SubmitAccepted(signed SignedTxV1) (BroadcastReceipt, error) {
	if len(signed.TxCBOR) == 0 || signed.TxHashHex == "" {
		return BroadcastReceipt{}, fmt.Errorf("cardano broadcast: empty signed tx")
	}
	net := strings.TrimSpace(s.Network)
	if net == "" {
		net = "preprod"
	}
	digest := sha256.Sum256(signed.TxCBOR)
	reply := map[string]any{
		"ok":           true,
		"method":       "local_sim_submitTx",
		"tx_id":        signed.TxHashHex,
		"cbor_sha256":  hex.EncodeToString(digest[:]),
		"accepted":     true,
		"not_preprod":  true,
		"not_mainnet":  true,
		"simulator":    "moatsign-p5-4-local-sim",
	}
	raw, _ := json.Marshal(reply)
	return BroadcastReceipt{
		TxID:      strings.ToLower(signed.TxHashHex),
		Network:   net,
		Source:    BroadcastSourceLocalSim,
		Submitted: time.Now().UTC().Format(time.RFC3339),
		TxSize:    signed.TxSizeBytes,
		BodyHash:  strings.ToLower(signed.TxHashHex),
		Note:      "local-sim accept only; NOT preprod cardano-node; NOT mainnet funds",
		NodeReply: raw,
	}, nil
}
