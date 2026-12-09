package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/algorand"
)

type algorandAdapter struct{}

func (algorandAdapter) Name() string       { return "algorand" }
func (algorandAdapter) Profiles() []string { return []string{"algorand"} }
func (algorandAdapter) Algorithm() string  { return AlgorithmFrost }
func (algorandAdapter) Scheme() string     { return SchemeEd25519 }
func (algorandAdapter) Recognize(body []byte) bool {
	var plan algorand.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return (net == algorand.NetworkMainnet || net == algorand.NetworkTestnet || net == algorand.NetworkLocal) && plan.Sender != "" &&
		plan.Receiver != "" && plan.AmountMicro != "" && strings.TrimSpace(plan.Note) != "" && plan.SigningPubKeyHex != ""
}
func (algorandAdapter) Prepare(body []byte) ([]Input, error) {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := algorand.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (algorandAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]algorand.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = algorand.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return algorand.Assemble(plan, ss)
}
func (algorandAdapter) VerifySigned(raw, body []byte) error {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return algorand.VerifySigned(raw, plan)
}
func (algorandAdapter) Address(pub []byte, _ string) (string, error) {
	return algorand.AddressFromPubKey(pub)
}
func (algorandAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchAlgorandNetwork(hostNetwork, plan.Network)
}
func (algorandAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	snd := algorand.NormalizeAddress(plan.Sender)
	if snd == "" {
		return nil, fmt.Errorf("algorand: missing sender for occupancy")
	}
	note, err := algorand.NormalizeNote(plan.Note)
	if err != nil {
		return nil, fmt.Errorf("algorand: note required for occupancy (shared_memo): %w", err)
	}
	id := snd + "#note:" + note
	return []Occupancy{{Kind: OccupancyAlgorandAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (algorandAdapter) AddressesEqual(a, b, _ string) bool {
	return algorand.NormalizeAddress(a) == algorand.NormalizeAddress(b)
}

func matchAlgorandNetwork(hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" {
		return fmt.Errorf("algorand: host network required")
	}
	if planNetwork == "" {
		return fmt.Errorf("algorand: plan network required")
	}
	if !strings.HasPrefix(planNetwork, "algorand-") {
		return fmt.Errorf("algorand: plan network %q is not an algorand-* label", planNetwork)
	}
	if hostNetwork == planNetwork {
		return nil
	}
	aliases := map[string]string{
		"algorand": "algorand-testnet", "algorand_testnet": "algorand-testnet",
		"algorand_local": "algorand-local", "local": "algorand-local",
		"algorand_mainnet": "algorand-mainnet",
	}
	hn, pn := aliases[hostNetwork], aliases[planNetwork]
	if hn == "" {
		hn = hostNetwork
	}
	if pn == "" {
		pn = planNetwork
	}
	if hn == pn {
		return nil
	}
	// local and testnet share genesis in lab.
	if (hn == algorand.NetworkLocal || hn == algorand.NetworkTestnet) &&
		(pn == algorand.NetworkLocal || pn == algorand.NetworkTestnet) {
		return nil
	}
	return fmt.Errorf("algorand: network mismatch plan %q host %q", planNetwork, hostNetwork)
}
