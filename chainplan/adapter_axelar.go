package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/axelar"
)

type axelarAdapter struct{}

func (axelarAdapter) Name() string       { return "axelar" }
func (axelarAdapter) Profiles() []string { return []string{"axelar"} }
func (axelarAdapter) Algorithm() string  { return AlgorithmECDSA }
func (axelarAdapter) Scheme() string     { return SchemeSecp256k1 }
func (axelarAdapter) Recognize(body []byte) bool {
	var plan axelar.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	from := strings.TrimSpace(plan.FromAddress)
	if strings.HasPrefix(from, "cosmos1") || strings.HasPrefix(from, "celestia1") || strings.HasPrefix(from, "osmo1") || strings.HasPrefix(from, "bbn1") {
		return false
	}
	return plan.ChainID != "" && strings.HasPrefix(from, "axelar1") && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (axelarAdapter) Prepare(body []byte) ([]Input, error) {
	var plan axelar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := axelar.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (axelarAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan axelar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]axelar.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = axelar.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return axelar.Assemble(plan, cs)
}
func (axelarAdapter) VerifySigned(raw, body []byte) error {
	var plan axelar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return axelar.VerifySigned(raw, plan)
}
func (axelarAdapter) Address(pub []byte, network string) (string, error) {
	return axelar.AddressFromUncompressed(pub, network)
}
func (axelarAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan axelar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	hostChainID = strings.TrimSpace(hostChainID)
	if hostNetwork == "" && hostChainID == "" {
		return fmt.Errorf("axelar: host network or chain id required")
	}
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("axelar: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil
	}
	if strings.HasPrefix(from, "cosmos1") || strings.HasPrefix(from, "celestia1") || strings.HasPrefix(from, "osmo1") || strings.HasPrefix(from, "bbn1") {
		return fmt.Errorf("axelar: cosmos1/celestia1/osmo1/bbn1 address rejected")
	}
	if hostNetwork == "" {
		hostNetwork = "axelar"
	}
	hrp := axelar.HRPFromNetwork(hostNetwork)
	if hrp != axelar.Bech32HRP {
		return fmt.Errorf("axelar: host network %q maps to hrp %q, want axelar", hostNetwork, hrp)
	}
	if _, err := axelar.DecodeAccAddress(from); err != nil {
		return fmt.Errorf("axelar: fromAddress: %w", err)
	}
	return nil
}
func (axelarAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan axelar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("axelar: missing from for occupancy")
	}
	memo := strings.TrimSpace(plan.Memo)
	if memo == "" {
		return nil, fmt.Errorf("axelar: memo required for occupancy (shared_memo)")
	}
	id := fmt.Sprintf("%s#memo:%s", from, memo)
	return []Occupancy{{Kind: OccupancyAxelarAccount, Network: strings.TrimSpace(plan.ChainID), Identity: id}}, nil
}
func (axelarAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
