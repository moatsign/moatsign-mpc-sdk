package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/hedera"
)

type hederaAdapter struct{}

func (hederaAdapter) Name() string       { return "hedera" }
func (hederaAdapter) Profiles() []string { return []string{"hedera"} }
func (hederaAdapter) Algorithm() string  { return AlgorithmFrost }
func (hederaAdapter) Scheme() string     { return SchemeEd25519 }
func (hederaAdapter) Recognize(body []byte) bool {
	var plan hedera.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return (net == hedera.NetworkTestnet || net == hedera.NetworkMainnet) && plan.Payer != "" &&
		plan.From != "" && plan.To != "" && plan.AmountTinybars != "" &&
		strings.TrimSpace(plan.Memo) != "" && plan.SigningPubKeyHex != ""
}
func (hederaAdapter) Prepare(body []byte) ([]Input, error) {
	var plan hedera.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := hedera.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (hederaAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan hedera.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]hedera.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = hedera.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return hedera.Assemble(plan, ss)
}
func (hederaAdapter) VerifySigned(raw, body []byte) error {
	var plan hedera.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return hedera.VerifySigned(raw, plan)
}
func (hederaAdapter) Address(pub []byte, _ string) (string, error) {
	return hedera.AddressFromPubKey(pub)
}
func (hederaAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan hedera.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchHederaNetwork(hostNetwork, plan.Network)
}
func (hederaAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan hedera.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	payer := hedera.NormalizeAlias(plan.Payer)
	if payer == "" {
		return nil, fmt.Errorf("hedera: missing payer alias for occupancy")
	}
	memo, err := hedera.NormalizeMemoText(plan.Memo)
	if err != nil {
		return nil, fmt.Errorf("hedera: memo required for occupancy (shared_memo): %w", err)
	}
	id := payer + "#memo:" + memo
	return []Occupancy{{Kind: OccupancyHederaAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (hederaAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := hedera.NormalizeAlias(a), hedera.NormalizeAlias(b)
	if na != "" || nb != "" {
		return na != "" && na == nb
	}
	ca, ea := hedera.CanonicalAccountID(a)
	cb, eb := hedera.CanonicalAccountID(b)
	return ea == nil && eb == nil && ca == cb
}

func matchHederaNetwork(hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" {
		return fmt.Errorf("hedera: host network required")
	}
	if planNetwork == "" {
		return fmt.Errorf("hedera: plan network required")
	}
	aliases := map[string]string{
		"hedera": "hedera-testnet", "hedera_testnet": "hedera-testnet",
		"hedera-testnet": "hedera-testnet", "test": "hedera-testnet", "testnet": "hedera-testnet",
		"nenv_hedera_testnet_test": "hedera-testnet",
		"hedera_mainnet":           "hedera-mainnet",
		"hedera-mainnet":           "hedera-mainnet",
	}
	hn, pn := aliases[hostNetwork], aliases[planNetwork]
	if hn == "" {
		hn = hostNetwork
	}
	if pn == "" {
		pn = planNetwork
	}
	if hn == pn && (pn == hedera.NetworkTestnet || pn == hedera.NetworkMainnet) {
		return nil
	}
	return fmt.Errorf("hedera: network mismatch plan %q host %q", planNetwork, hostNetwork)
}
