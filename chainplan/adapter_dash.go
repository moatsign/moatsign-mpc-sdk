package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/dash"
)

type dashAdapter struct{}

func (dashAdapter) Name() string       { return "dash" }
func (dashAdapter) Profiles() []string { return []string{"dash"} }
func (dashAdapter) Algorithm() string  { return AlgorithmECDSA }
func (dashAdapter) Scheme() string     { return SchemeSecp256k1 }
func (dashAdapter) Recognize(body []byte) bool {
	var plan dash.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (dashAdapter) Prepare(body []byte) ([]Input, error) {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := dash.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (dashAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ds := make([]dash.Signature, len(sigs))
	for i, s := range sigs {
		ds[i] = dash.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return dash.Assemble(plan, ds)
}
func (dashAdapter) VerifySigned(raw, body []byte) error {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return dash.VerifySigned(raw, plan)
}
func (dashAdapter) Address(pub []byte, network string) (string, error) {
	return dash.P2PKHAddressFromUncompressed(pub, network)
}
func (dashAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("dash", hostNetwork, plan.Network)
}
func (dashAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("dash: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("dash: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("dash: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyDashOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (dashAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return a == b
}
