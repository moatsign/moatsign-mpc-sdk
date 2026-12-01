package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/kaspa"
)

type kaspaAdapter struct{}

func (kaspaAdapter) Name() string       { return "kaspa" }
func (kaspaAdapter) Profiles() []string { return []string{"kaspa"} }
func (kaspaAdapter) Algorithm() string  { return AlgorithmECDSA }
func (kaspaAdapter) Scheme() string     { return SchemeSecp256k1 }
func (kaspaAdapter) Recognize(body []byte) bool {
	var plan kaspa.UTXOPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Schema == kaspa.PlanSchemaName && plan.Network != "" && len(plan.Inputs) > 0 &&
		plan.RecipientAddress != "" && plan.TargetSompi > 0
}
func (kaspaAdapter) Prepare(body []byte) ([]Input, error) {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := kaspa.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (kaspaAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ks := make([]kaspa.Signature, len(sigs))
	for i, s := range sigs {
		ks[i] = kaspa.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return kaspa.Assemble(plan, ks)
}
func (kaspaAdapter) VerifySigned(raw, body []byte) error {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return kaspa.VerifySigned(raw, plan)
}
func (kaspaAdapter) Address(pub []byte, network string) (string, error) {
	return kaspa.ECDSAAddressFromUncompressed(pub, network)
}
func (kaspaAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("kaspa", hostNetwork, plan.Network)
}
func (kaspaAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("kaspa: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Index)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("kaspa: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("kaspa: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyKaspaOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (kaspaAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
