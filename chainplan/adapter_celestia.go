package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/celestia"
)

type celestiaAdapter struct{}

func (celestiaAdapter) Name() string       { return "celestia" }
func (celestiaAdapter) Profiles() []string { return []string{"celestia"} }
func (celestiaAdapter) Algorithm() string  { return AlgorithmECDSA }
func (celestiaAdapter) Scheme() string     { return SchemeSecp256k1 }
func (celestiaAdapter) Recognize(body []byte) bool {
	var plan celestia.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	from := strings.TrimSpace(plan.FromAddress)
	return plan.ChainID != "" && strings.HasPrefix(from, "celestia1") && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (celestiaAdapter) Prepare(body []byte) ([]Input, error) {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := celestia.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (celestiaAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]celestia.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = celestia.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return celestia.Assemble(plan, cs)
}
func (celestiaAdapter) VerifySigned(raw, body []byte) error {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return celestia.VerifySigned(raw, plan)
}
func (celestiaAdapter) Address(pub []byte, network string) (string, error) {
	return celestia.AddressFromUncompressed(pub, network)
}
func (celestiaAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	hostChainID = strings.TrimSpace(hostChainID)
	if hostNetwork == "" && hostChainID == "" {
		return fmt.Errorf("celestia: host network or chain id required")
	}
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("celestia: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil
	}
	if strings.HasPrefix(from, "cosmos1") {
		return fmt.Errorf("celestia: cosmos1 address rejected")
	}
	if hostNetwork == "" {
		hostNetwork = "celestia"
	}
	hrp := celestia.HRPFromNetwork(hostNetwork)
	if hrp != celestia.Bech32HRP {
		return fmt.Errorf("celestia: host network %q maps to hrp %q, want celestia", hostNetwork, hrp)
	}
	if _, err := celestia.DecodeAccAddress(from); err != nil {
		return fmt.Errorf("celestia: fromAddress: %w", err)
	}
	return nil
}
func (celestiaAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("celestia: missing from for occupancy")
	}
	memo := strings.TrimSpace(plan.Memo)
	if memo == "" {
		return nil, fmt.Errorf("celestia: memo required for occupancy (shared_memo)")
	}
	id := fmt.Sprintf("%s#memo:%s", from, memo)
	return []Occupancy{{Kind: OccupancyCelestiaAccount, Network: strings.TrimSpace(plan.ChainID), Identity: id}}, nil
}
func (celestiaAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
