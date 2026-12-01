package chainplan

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/ton"
)

type tonAdapter struct{}

func (tonAdapter) Name() string       { return "ton" }
func (tonAdapter) Profiles() []string { return []string{"ton"} }
func (tonAdapter) Algorithm() string  { return AlgorithmFrost }
func (tonAdapter) Scheme() string     { return SchemeEd25519 }
func (tonAdapter) Recognize(body []byte) bool {
	if len(body) == 0 || body[0] != '{' {
		return false
	}
	var probe map[string]any
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	if schema, _ := probe["schema"].(string); schema == ton.JettonPlanSchemaName {
		var plan ton.JettonTransferPlan
		return json.Unmarshal(body, &plan) == nil && plan.FromAddress != "" && plan.JettonWallet != "" && plan.SigningPubKeyHex != ""
	}
	var plan ton.TransferPlan
	if json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.FromAddress != "" && plan.ToAddress != "" && plan.AmountNanoTON > 0 && plan.SigningPubKeyHex != ""
}
func (tonAdapter) Prepare(body []byte) ([]Input, error) {
	if tonIsJetton(body) {
		var plan ton.JettonTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		prepared, err := ton.PrepareJetton(plan)
		if err != nil {
			return nil, err
		}
		out := make([]Input, len(prepared.Inputs))
		for i, in := range prepared.Inputs {
			out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
		}
		return out, nil
	}
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := ton.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (tonAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	ts := make([]ton.Signature, len(sigs))
	for i, s := range sigs {
		ts[i] = ton.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	if tonIsJetton(body) {
		var plan ton.JettonTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return ton.AssembleJetton(plan, ts)
	}
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	return ton.Assemble(plan, ts)
}
func (tonAdapter) VerifySigned(raw, body []byte) error {
	if tonIsJetton(body) {
		var plan ton.JettonTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return ton.VerifySignedJetton(raw, plan)
	}
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return ton.VerifySigned(raw, plan)
}
func (tonAdapter) Address(pub []byte, network string) (string, error) {
	netID := ton.NetworkGlobalIDTestnet
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "mainnet", "ton-mainnet":
		netID = ton.NetworkGlobalIDMainnet
	case "testnet", "ton-testnet", "localnet", "ton-local", "":
		netID = ton.NetworkGlobalIDTestnet
	default:
		if n, err := strconv.ParseInt(network, 10, 32); err == nil {
			netID = int32(n)
		}
	}
	return ton.AddressFromPubKey(pub, netID)
}
// BindNetwork is intentionally a no-op: TON workchain selection is carried in
// Address()/plan fields, not a host network label.
func (tonAdapter) BindNetwork(_, _ string, _ []byte) error { return nil }
func (tonAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	if tonIsJetton(body) {
		var plan ton.JettonTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		from := ton.NormalizeAddress(plan.FromAddress)
		wallet := ton.NormalizeAddress(plan.JettonWallet)
		if from == "" || wallet == "" {
			return nil, fmt.Errorf("ton: missing from/jettonWallet for occupancy")
		}
		// Not looser than shared_memo native: bind account + jetton wallet + seqno.
		id := from + "#jetton:" + wallet + "#seqno:" + strconv.FormatUint(uint64(plan.Seqno), 10)
		return []Occupancy{{Kind: OccupancyTONAccount, Network: "", Identity: id}}, nil
	}
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := ton.NormalizeAddress(plan.FromAddress)
	if from == "" {
		from = strings.TrimSpace(plan.FromAddress)
	}
	if from == "" {
		return nil, fmt.Errorf("ton: missing from for occupancy")
	}
	memo := strings.TrimSpace(plan.Comment)
	if memo == "" {
		return nil, fmt.Errorf("ton: memo/comment required for occupancy (shared_memo)")
	}
	id := from + "#memo:" + memo
	return []Occupancy{{Kind: OccupancyTONAccount, Network: "", Identity: id}}, nil
}

func tonIsJetton(body []byte) bool {
	var probe map[string]any
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	schema, _ := probe["schema"].(string)
	return schema == ton.JettonPlanSchemaName
}
func (tonAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := ton.NormalizeAddress(a), ton.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
