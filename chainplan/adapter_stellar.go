package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/stellar"
)

type stellarAdapter struct{}

func (stellarAdapter) Name() string       { return "stellar" }
func (stellarAdapter) Profiles() []string { return []string{"stellar"} }
func (stellarAdapter) Algorithm() string  { return AlgorithmFrost }
func (stellarAdapter) Scheme() string     { return SchemeEd25519 }
func (stellarAdapter) Recognize(body []byte) bool {
	var plan stellar.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return strings.HasPrefix(net, "stellar-") && plan.SourceAccount != "" && plan.Destination != "" &&
		plan.AmountStroops != "" && plan.MemoType == stellar.MemoTypeID && plan.MemoID != "" && plan.SigningPubKeyHex != ""
}
func (stellarAdapter) Prepare(body []byte) ([]Input, error) {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := stellar.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (stellarAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]stellar.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = stellar.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return stellar.Assemble(plan, ss)
}
func (stellarAdapter) VerifySigned(raw, body []byte) error {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return stellar.VerifySigned(raw, plan)
}
func (stellarAdapter) Address(pub []byte, _ string) (string, error) {
	return stellar.AddressFromPubKey(pub)
}
func (stellarAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchStellarNetwork(hostNetwork, plan.Network)
}
func (stellarAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	src := stellar.NormalizeAddress(plan.SourceAccount)
	if src == "" {
		return nil, fmt.Errorf("stellar: missing source for occupancy")
	}
	memoID, err := stellar.NormalizeMemoID(plan.MemoID)
	if err != nil {
		return nil, fmt.Errorf("stellar: memoId required for occupancy (shared_memo): %w", err)
	}
	id := src + "#memo_id:" + memoID
	return []Occupancy{{Kind: OccupancyStellarAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (stellarAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

func matchStellarNetwork(hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" {
		return fmt.Errorf("stellar: host network required")
	}
	if planNetwork == "" {
		return fmt.Errorf("stellar: plan network required")
	}
	if !strings.HasPrefix(planNetwork, "stellar-") {
		return fmt.Errorf("stellar: plan network %q is not a stellar-* label", planNetwork)
	}
	if hostNetwork == planNetwork {
		return nil
	}
	aliases := map[string]string{
		"stellar": "stellar-mainnet", "stellar_mainnet": "stellar-mainnet",
		"stellar_testnet": "stellar-testnet", "testnet": "stellar-testnet",
		"stellar_local": "stellar-testnet", "local": "stellar-testnet",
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
	return fmt.Errorf("stellar: network mismatch plan %q host %q", planNetwork, hostNetwork)
}
