package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/movement"
)

type movementAdapter struct{}

func (movementAdapter) Name() string       { return "movement" }
func (movementAdapter) Profiles() []string { return []string{"movement"} }
func (movementAdapter) Algorithm() string  { return AlgorithmFrost }
func (movementAdapter) Scheme() string     { return SchemeEd25519 }
func (movementAdapter) Recognize(body []byte) bool {
	var plan movement.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return strings.HasPrefix(net, "movement-") && plan.FromAddress != "" && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (movementAdapter) Prepare(body []byte) ([]Input, error) {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := movement.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (movementAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]movement.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = movement.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return movement.Assemble(plan, ss)
}
func (movementAdapter) VerifySigned(raw, body []byte) error {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return movement.VerifySigned(raw, plan)
}
func (movementAdapter) Address(pub []byte, _ string) (string, error) {
	return movement.AddressFromPubKey(pub)
}
func (movementAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchAptosFamilyNetwork("movement", hostNetwork, plan.Network)
}
func (movementAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := movement.NormalizeAddress(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("movement: missing from for occupancy")
	}
	id := from + "#sequence:" + strings.TrimSpace(plan.SequenceNumber)
	return []Occupancy{{Kind: OccupancyMovementAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (movementAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := movement.NormalizeAddress(a), movement.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
