package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
)

type cosmosAdapter struct{}

func (cosmosAdapter) Name() string       { return "cosmos" }
func (cosmosAdapter) Profiles() []string { return []string{"cosmos"} }
func (cosmosAdapter) Algorithm() string  { return AlgorithmECDSA }
func (cosmosAdapter) Scheme() string     { return SchemeSecp256k1 }
func (cosmosAdapter) Recognize(body []byte) bool {
	var plan cosmos.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.ChainID != "" && plan.FromAddress != "" && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (cosmosAdapter) Prepare(body []byte) ([]Input, error) {
	var plan cosmos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := cosmos.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (cosmosAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan cosmos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]cosmos.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = cosmos.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return cosmos.Assemble(plan, cs)
}
func (cosmosAdapter) VerifySigned(raw, body []byte) error {
	var plan cosmos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return cosmos.VerifySigned(raw, plan)
}
func (cosmosAdapter) Address(pub []byte, network string) (string, error) {
	hrp, err := cosmos.HRPFromNetwork(network)
	if err != nil {
		return "", err
	}
	return cosmos.AccAddressFromUncompressedHRP(hrp, pub)
}
func (cosmosAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan cosmos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	hostChainID = strings.TrimSpace(hostChainID)
	if hostNetwork == "" && hostChainID == "" {
		return fmt.Errorf("cosmos: host network or chain id required")
	}
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("cosmos: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
	}
	// HRP binding when host network label is set (default cosmos).
	// Celestia uses HRP celestia; plumbing is available via cosmos Bech32HRP.
	if hostNetwork != "" {
		hostHRP, err := cosmos.HRPFromNetwork(hostNetwork)
		if err != nil {
			return fmt.Errorf("cosmos: %w", err)
		}
		if from := strings.TrimSpace(plan.FromAddress); from != "" {
			if _, err := cosmos.DecodeAccAddressHRP(from, hostHRP); err != nil {
				return fmt.Errorf("cosmos: fromAddress HRP vs host network %q: %w", hostNetwork, err)
			}
		}
	}
	return nil
}
func (cosmosAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan cosmos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("cosmos: missing from for occupancy")
	}
	memo := strings.TrimSpace(plan.Memo)
	if memo == "" {
		return nil, fmt.Errorf("cosmos: memo required for occupancy (shared_memo)")
	}
	// Identity folds memo so same shared account + different memos are
	// distinguishable under shared-memo occupancy. Format: address#memo:<text>
	id := fmt.Sprintf("%s#memo:%s", from, memo)
	return []Occupancy{{Kind: OccupancyCosmosAccount, Network: strings.TrimSpace(plan.ChainID), Identity: id}}, nil
}
func (cosmosAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
