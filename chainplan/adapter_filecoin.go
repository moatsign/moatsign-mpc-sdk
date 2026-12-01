package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/filecoin"
)

type filecoinAdapter struct{}

func (filecoinAdapter) Name() string       { return "filecoin" }
func (filecoinAdapter) Profiles() []string { return []string{"filecoin"} }
func (filecoinAdapter) Algorithm() string  { return AlgorithmECDSA }
func (filecoinAdapter) Scheme() string     { return SchemeSecp256k1 }
func (filecoinAdapter) Recognize(body []byte) bool {
	var plan filecoin.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Schema == filecoin.PlanSchemaName && plan.FromAddress != "" && plan.ToAddress != "" && plan.SigningPubKey != ""
}
func (filecoinAdapter) Prepare(body []byte) ([]Input, error) {
	var plan filecoin.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := filecoin.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (filecoinAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan filecoin.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	fs := make([]filecoin.Signature, len(sigs))
	for i, s := range sigs {
		fs[i] = filecoin.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return filecoin.Assemble(plan, fs)
}
func (filecoinAdapter) VerifySigned(raw, body []byte) error {
	var plan filecoin.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return filecoin.VerifySigned(raw, plan)
}
func (filecoinAdapter) Address(pub []byte, network string) (string, error) {
	return filecoin.F1AddressFromUncompressed(pub, network)
}
func (filecoinAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan filecoin.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	if hostNetwork == "" {
		return fmt.Errorf("filecoin: host network required")
	}
	testnet, err := filecoinNetworkIsTest(hostNetwork)
	if err != nil {
		return err
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil
	}
	wantPrefix := "f"
	if testnet {
		wantPrefix = "t"
	}
	if !strings.HasPrefix(strings.ToLower(from), wantPrefix+"1") {
		return fmt.Errorf("filecoin: from_address network prefix vs host %q", hostNetwork)
	}
	return nil
}
func (filecoinAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan filecoin.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(plan.FromAddress)
	nonce := strings.TrimSpace(plan.Nonce)
	if from == "" || nonce == "" {
		return nil, fmt.Errorf("filecoin: missing from/nonce for occupancy")
	}
	id := fmt.Sprintf("%s#nonce:%s", strings.ToLower(from), nonce)
	net := "mainnet"
	if strings.HasPrefix(strings.ToLower(from), "t1") {
		net = "calibration"
	}
	return []Occupancy{{Kind: OccupancyFilecoinAccount, Network: net, Identity: id}}, nil
}
func (filecoinAdapter) AddressesEqual(a, b, _ string) bool {
	return filecoin.RobustF1Equal(a, b)
}

func filecoinNetworkIsTest(network string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "mainnet", "filecoin", "f", "filecoin_mainnet":
		return false, nil
	case "testnet", "calibration", "calibnet", "t", "filecoin_calibration", "filecoin_testnet":
		return true, nil
	default:
		return false, fmt.Errorf("filecoin: unsupported network %q", network)
	}
}
