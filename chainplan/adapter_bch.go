package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/bch"
)

type bchAdapter struct{}

func (bchAdapter) Name() string       { return "bch" }
func (bchAdapter) Profiles() []string { return []string{"bch", "bitcoincash"} }
func (bchAdapter) Algorithm() string  { return AlgorithmECDSA }
func (bchAdapter) Scheme() string     { return SchemeSecp256k1 }
func (bchAdapter) Recognize(body []byte) bool {
	var plan bch.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (bchAdapter) Prepare(body []byte) ([]Input, error) {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := bch.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (bchAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	bs := make([]bch.Signature, len(sigs))
	for i, s := range sigs {
		bs[i] = bch.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return bch.Assemble(plan, bs)
}
func (bchAdapter) VerifySigned(raw, body []byte) error {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return bch.VerifySigned(raw, plan)
}
func (bchAdapter) Address(pub []byte, network string) (string, error) {
	return bch.P2PKHAddressFromUncompressed(pub, network)
}
func (bchAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("bch", hostNetwork, plan.Network)
}
func (bchAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("bch: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("bch: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("bch: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyBCHOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (bchAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(a, b)
}
