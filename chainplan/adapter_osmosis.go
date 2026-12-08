package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/osmosis"
)

type osmosisAdapter struct{}

func (osmosisAdapter) Name() string       { return "osmosis" }
func (osmosisAdapter) Profiles() []string { return []string{"osmosis"} }
func (osmosisAdapter) Algorithm() string  { return AlgorithmECDSA }
func (osmosisAdapter) Scheme() string     { return SchemeSecp256k1 }
func (osmosisAdapter) Recognize(body []byte) bool {
	var plan osmosis.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	from := strings.TrimSpace(plan.FromAddress)
	if strings.HasPrefix(from, "cosmos1") || strings.HasPrefix(from, "celestia1") {
		return false
	}
	return plan.ChainID != "" && strings.HasPrefix(from, "osmo1") && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (osmosisAdapter) Prepare(body []byte) ([]Input, error) {
	var plan osmosis.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := osmosis.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (osmosisAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan osmosis.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]osmosis.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = osmosis.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return osmosis.Assemble(plan, cs)
}
func (osmosisAdapter) VerifySigned(raw, body []byte) error {
	var plan osmosis.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return osmosis.VerifySigned(raw, plan)
}
func (osmosisAdapter) Address(pub []byte, network string) (string, error) {
	return osmosis.AddressFromUncompressed(pub, network)
}
func (osmosisAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan osmosis.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	hostChainID = strings.TrimSpace(hostChainID)
	if hostNetwork == "" && hostChainID == "" {
		return fmt.Errorf("osmosis: host network or chain id required")
	}
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("osmosis: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil
	}
	if strings.HasPrefix(from, "cosmos1") || strings.HasPrefix(from, "celestia1") {
		return fmt.Errorf("osmosis: cosmos1/celestia1 address rejected")
	}
	if hostNetwork == "" {
		hostNetwork = "osmosis"
	}
	hrp := osmosis.HRPFromNetwork(hostNetwork)
	if hrp != osmosis.Bech32HRP {
		return fmt.Errorf("osmosis: host network %q maps to hrp %q, want osmo", hostNetwork, hrp)
	}
	if _, err := osmosis.DecodeAccAddress(from); err != nil {
		return fmt.Errorf("osmosis: fromAddress: %w", err)
	}
	return nil
}
func (osmosisAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan osmosis.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("osmosis: missing from for occupancy")
	}
	memo := strings.TrimSpace(plan.Memo)
	if memo == "" {
		return nil, fmt.Errorf("osmosis: memo required for occupancy (shared_memo)")
	}
	id := fmt.Sprintf("%s#memo:%s", from, memo)
	return []Occupancy{{Kind: OccupancyOsmosisAccount, Network: strings.TrimSpace(plan.ChainID), Identity: id}}, nil
}
func (osmosisAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
