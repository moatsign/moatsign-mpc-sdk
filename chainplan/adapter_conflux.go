package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/conflux"
)

type confluxAdapter struct{}

func (confluxAdapter) Name() string       { return "conflux_core" }
func (confluxAdapter) Profiles() []string { return []string{"conflux_core", "conflux"} }
func (confluxAdapter) Algorithm() string  { return AlgorithmECDSA }
func (confluxAdapter) Scheme() string     { return SchemeSecp256k1 }
func (confluxAdapter) Recognize(body []byte) bool {
	var plan conflux.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Schema == conflux.PlanSchemaName && plan.FromAddress != "" && plan.ToAddress != "" && plan.SigningPubKey != ""
}
func (confluxAdapter) Prepare(body []byte) ([]Input, error) {
	var plan conflux.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := conflux.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (confluxAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan conflux.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]conflux.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = conflux.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return conflux.Assemble(plan, cs)
}
func (confluxAdapter) VerifySigned(raw, body []byte) error {
	var plan conflux.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return conflux.VerifySigned(raw, plan)
}
func (confluxAdapter) Address(pub []byte, network string) (string, error) {
	return conflux.AddressFromUncompressed(pub, network)
}
func (confluxAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan conflux.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	if hostChainID != "" && strings.TrimSpace(plan.ChainID) != strings.TrimSpace(hostChainID) {
		return fmt.Errorf("conflux: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	if hostNetwork == "" {
		return fmt.Errorf("conflux: host network required")
	}
	lower := strings.ToLower(hostNetwork)
	if strings.Contains(lower, "espace") || strings.Contains(lower, "evm") || strings.HasPrefix(lower, "0x") {
		return fmt.Errorf("conflux: eSpace/EVM network %q rejected on conflux_core", hostNetwork)
	}
	testnet, err := confluxNetworkIsTest(hostNetwork)
	if err != nil {
		return err
	}
	from := conflux.NormalizeAddress(plan.FromAddress)
	wantPrefix := "cfx:"
	if testnet {
		wantPrefix = "cfxtest:"
	}
	if !strings.HasPrefix(from, wantPrefix) {
		return fmt.Errorf("conflux: from_address prefix vs host %q", hostNetwork)
	}
	return nil
}
func (confluxAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan conflux.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := conflux.NormalizeAddress(plan.FromAddress)
	nonce := strings.TrimSpace(plan.Nonce)
	if from == "" || nonce == "" {
		return nil, fmt.Errorf("conflux: missing from/nonce for occupancy")
	}
	id := fmt.Sprintf("%s#nonce:%s", from, nonce)
	return []Occupancy{{Kind: OccupancyConfluxAccount, Network: strings.TrimSpace(plan.ChainID), Identity: id}}, nil
}
func (confluxAdapter) AddressesEqual(a, b, _ string) bool {
	return conflux.CIP37Equal(a, b)
}

func confluxNetworkIsTest(network string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "mainnet", "cfx", "conflux", "conflux_mainnet", "conflux_core":
		return false, nil
	case "testnet", "cfxtest", "conflux_testnet", "conflux_core_testnet":
		return true, nil
	case "1":
		return true, nil
	case "1029":
		return false, nil
	default:
		return false, fmt.Errorf("conflux: unsupported network %q", network)
	}
}
