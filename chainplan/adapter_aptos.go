package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/aptos"
)

type aptosAdapter struct{}

func (aptosAdapter) Name() string       { return "aptos" }
func (aptosAdapter) Profiles() []string { return []string{"aptos"} }
func (aptosAdapter) Algorithm() string  { return AlgorithmFrost }
func (aptosAdapter) Scheme() string     { return SchemeEd25519 }
func (aptosAdapter) Recognize(body []byte) bool {
	var plan aptos.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return strings.HasPrefix(net, "aptos-") && plan.FromAddress != "" && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (aptosAdapter) Prepare(body []byte) ([]Input, error) {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := aptos.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (aptosAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]aptos.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = aptos.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return aptos.Assemble(plan, ss)
}
func (aptosAdapter) VerifySigned(raw, body []byte) error {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return aptos.VerifySigned(raw, plan)
}
func (aptosAdapter) Address(pub []byte, _ string) (string, error) {
	return aptos.AddressFromPubKey(pub)
}
func (aptosAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchAptosFamilyNetwork("aptos", hostNetwork, plan.Network)
}
func (aptosAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := aptos.NormalizeAddress(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("aptos: missing from for occupancy")
	}
	id := from + "#sequence:" + strings.TrimSpace(plan.SequenceNumber)
	return []Occupancy{{Kind: OccupancyAptosAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (aptosAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := aptos.NormalizeAddress(a), aptos.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
