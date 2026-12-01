package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/sui"
)

type suiAdapter struct{}

func (suiAdapter) Name() string       { return "sui" }
func (suiAdapter) Profiles() []string { return []string{"sui"} }
func (suiAdapter) Algorithm() string  { return AlgorithmFrost }
func (suiAdapter) Scheme() string     { return SchemeEd25519 }
func (suiAdapter) Recognize(body []byte) bool {
	var plan sui.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Sender != "" && plan.Recipient != "" && plan.Amount != "" && plan.GasObjectID != "" && plan.SigningPubKeyHex != ""
}
func (suiAdapter) Prepare(body []byte) ([]Input, error) {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := sui.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (suiAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]sui.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = sui.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return sui.Assemble(plan, ss)
}
func (suiAdapter) VerifySigned(raw, body []byte) error {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return sui.VerifySigned(raw, plan)
}
func (suiAdapter) Address(pub []byte, _ string) (string, error) {
	return sui.AddressFromPubKey(pub)
}
func (suiAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	planNet := strings.TrimSpace(plan.Network)
	if hostNetwork == "" {
		return fmt.Errorf("sui: host network required")
	}
	if planNet == "" {
		return fmt.Errorf("sui: plan network required")
	}
	if !strings.EqualFold(planNet, hostNetwork) {
		return fmt.Errorf("sui: network mismatch plan %q host %q", planNet, hostNetwork)
	}
	return nil
}
func (suiAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	obj := sui.NormalizeAddress(plan.GasObjectID)
	if obj == "" {
		obj = strings.ToLower(strings.TrimSpace(plan.GasObjectID))
	}
	if obj == "" {
		return nil, fmt.Errorf("sui: missing gas object for occupancy")
	}
	// Conflict on stable object ID only: changing GasVersion must not bypass
	// an open claim. Version/digest stay on the frozen plan for VerifySigned.
	_ = plan.GasVersion
	return []Occupancy{{
		Kind: OccupancySuiObject, Network: strings.TrimSpace(plan.Network), Identity: obj,
	}}, nil
}
func (suiAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := sui.NormalizeAddress(a), sui.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
