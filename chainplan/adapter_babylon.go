package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/babylon"
)

type babylonAdapter struct{}

func (babylonAdapter) Name() string       { return "babylon" }
func (babylonAdapter) Profiles() []string { return []string{"babylon"} }
func (babylonAdapter) Algorithm() string  { return AlgorithmECDSA }
func (babylonAdapter) Scheme() string     { return SchemeSecp256k1 }
func (babylonAdapter) Recognize(body []byte) bool {
	var plan babylon.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	from := strings.TrimSpace(plan.FromAddress)
	if strings.HasPrefix(from, "cosmos1") || strings.HasPrefix(from, "celestia1") || strings.HasPrefix(from, "osmo1") || strings.HasPrefix(from, "axelar1") {
		return false
	}
	return plan.ChainID != "" && strings.HasPrefix(from, "bbn1") && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (babylonAdapter) Prepare(body []byte) ([]Input, error) {
	var plan babylon.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := babylon.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (babylonAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan babylon.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]babylon.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = babylon.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return babylon.Assemble(plan, cs)
}
func (babylonAdapter) VerifySigned(raw, body []byte) error {
	var plan babylon.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return babylon.VerifySigned(raw, plan)
}
func (babylonAdapter) Address(pub []byte, network string) (string, error) {
	return babylon.AddressFromUncompressed(pub, network)
}
func (babylonAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan babylon.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	hostChainID = strings.TrimSpace(hostChainID)
	if hostNetwork == "" && hostChainID == "" {
		return fmt.Errorf("babylon: host network or chain id required")
	}
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("babylon: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
	}
	if hostChainID == "bbn-test-5" {
		return fmt.Errorf("babylon: bbn-test-5 is not a chain-id key")
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil
	}
	if strings.HasPrefix(from, "cosmos1") || strings.HasPrefix(from, "celestia1") || strings.HasPrefix(from, "osmo1") || strings.HasPrefix(from, "axelar1") {
		return fmt.Errorf("babylon: cosmos1/celestia1/osmo1/axelar1 address rejected")
	}
	if hostNetwork == "" {
		hostNetwork = "babylon"
	}
	hrp := babylon.HRPFromNetwork(hostNetwork)
	if hrp != babylon.Bech32HRP {
		return fmt.Errorf("babylon: host network %q maps to hrp %q, want bbn", hostNetwork, hrp)
	}
	if _, err := babylon.DecodeAccAddress(from); err != nil {
		return fmt.Errorf("babylon: fromAddress: %w", err)
	}
	return nil
}
func (babylonAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan babylon.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("babylon: missing from for occupancy")
	}
	memo := strings.TrimSpace(plan.Memo)
	if memo == "" {
		return nil, fmt.Errorf("babylon: memo required for occupancy (shared_memo)")
	}
	id := fmt.Sprintf("%s#memo:%s", from, memo)
	return []Occupancy{{Kind: OccupancyBabylonAccount, Network: strings.TrimSpace(plan.ChainID), Identity: id}}, nil
}
func (babylonAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
