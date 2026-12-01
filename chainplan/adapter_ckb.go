package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/ckb"
)

type ckbAdapter struct{}

func (ckbAdapter) Name() string       { return "ckb" }
func (ckbAdapter) Profiles() []string { return []string{"ckb"} }
func (ckbAdapter) Algorithm() string  { return AlgorithmECDSA }
func (ckbAdapter) Scheme() string     { return SchemeSecp256k1 }
func (ckbAdapter) Recognize(body []byte) bool {
	var plan ckb.CellPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Schema == ckb.PlanSchemaName && plan.Network != "" && len(plan.Inputs) > 0 &&
		plan.RecipientAddress != "" && plan.TargetShannon != ""
}
func (ckbAdapter) Prepare(body []byte) ([]Input, error) {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := ckb.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (ckbAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]ckb.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = ckb.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return ckb.Assemble(plan, cs)
}
func (ckbAdapter) VerifySigned(raw, body []byte) error {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return ckb.VerifySigned(raw, plan)
}
func (ckbAdapter) Address(pub []byte, network string) (string, error) {
	return ckb.SecpBlake160AddressFromUncompressed(pub, network)
}
func (ckbAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("ckb", hostNetwork, plan.Network)
}
func (ckbAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("ckb: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxHash, in.Index)
		if strings.TrimSpace(in.TxHash) == "" {
			return nil, fmt.Errorf("ckb: input %d missing tx_hash", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("ckb: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyCKBOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (ckbAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
