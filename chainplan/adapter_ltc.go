package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/ltc"
)

type ltcAdapter struct{}

func (ltcAdapter) Name() string       { return "ltc" }
func (ltcAdapter) Profiles() []string { return []string{"ltc", "litecoin"} }
func (ltcAdapter) Algorithm() string  { return AlgorithmECDSA }
func (ltcAdapter) Scheme() string     { return SchemeSecp256k1 }
func (ltcAdapter) Recognize(body []byte) bool {
	var plan ltc.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (ltcAdapter) Prepare(body []byte) ([]Input, error) {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := ltc.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (ltcAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ls := make([]ltc.Signature, len(sigs))
	for i, s := range sigs {
		ls[i] = ltc.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return ltc.Assemble(plan, ls)
}
func (ltcAdapter) VerifySigned(raw, body []byte) error {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return ltc.VerifySigned(raw, plan)
}
func (ltcAdapter) Address(pub []byte, network string) (string, error) {
	return ltc.P2WPKHAddressFromUncompressed(pub, network)
}
func (ltcAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("ltc", hostNetwork, plan.Network)
}
func (ltcAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("ltc: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("ltc: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("ltc: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyLTCOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (ltcAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(a, b)
}
