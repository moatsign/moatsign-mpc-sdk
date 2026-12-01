package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/doge"
)

type dogeAdapter struct{}

func (dogeAdapter) Name() string       { return "doge" }
func (dogeAdapter) Profiles() []string { return []string{"doge", "dogecoin"} }
func (dogeAdapter) Algorithm() string  { return AlgorithmECDSA }
func (dogeAdapter) Scheme() string     { return SchemeSecp256k1 }
func (dogeAdapter) Recognize(body []byte) bool {
	var plan doge.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (dogeAdapter) Prepare(body []byte) ([]Input, error) {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := doge.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (dogeAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ds := make([]doge.Signature, len(sigs))
	for i, s := range sigs {
		ds[i] = doge.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return doge.Assemble(plan, ds)
}
func (dogeAdapter) VerifySigned(raw, body []byte) error {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return doge.VerifySigned(raw, plan)
}
func (dogeAdapter) Address(pub []byte, network string) (string, error) {
	return doge.P2PKHAddressFromUncompressed(pub, network)
}
func (dogeAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("doge", hostNetwork, plan.Network)
}
func (dogeAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("doge: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("doge: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("doge: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyDogeOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (dogeAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return a == b
}
