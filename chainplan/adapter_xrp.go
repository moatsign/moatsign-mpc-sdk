package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/xrp"
)

type xrpAdapter struct{}

func (xrpAdapter) Name() string { return "xrp" }
func (xrpAdapter) Profiles() []string {
	// xrpl: Hub code alias (KnownAddressEncodings family xrpl).
	return []string{"xrp", "xrpl"}
}
func (xrpAdapter) Algorithm() string { return AlgorithmECDSA }
func (xrpAdapter) Scheme() string    { return SchemeSecp256k1 }
func (xrpAdapter) Recognize(body []byte) bool {
	var plan xrp.PaymentPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Account != "" && plan.Destination != "" && plan.AmountDrops > 0 && plan.SigningPubKeyHex != ""
}
func (xrpAdapter) Prepare(body []byte) ([]Input, error) {
	var plan xrp.PaymentPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := xrp.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (xrpAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan xrp.PaymentPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	xs := make([]xrp.Signature, len(sigs))
	for i, s := range sigs {
		xs[i] = xrp.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return xrp.Assemble(plan, xs)
}
func (xrpAdapter) VerifySigned(raw, body []byte) error {
	var plan xrp.PaymentPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return xrp.VerifySigned(raw, plan)
}
func (xrpAdapter) Address(pub []byte, _ string) (string, error) {
	return xrp.ClassicAddressFromUncompressed(pub)
}
func (xrpAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan xrp.PaymentPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	planNet := strings.TrimSpace(plan.Network)
	if hostNetwork == "" {
		return fmt.Errorf("xrp: host network required")
	}
	if planNet == "" {
		return fmt.Errorf("xrp: plan network required")
	}
	if !strings.EqualFold(planNet, hostNetwork) {
		return fmt.Errorf("xrp: network mismatch plan %q host %q", planNet, hostNetwork)
	}
	return nil
}
func (xrpAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan xrp.PaymentPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	acct := strings.TrimSpace(plan.Account)
	if acct == "" {
		return nil, fmt.Errorf("xrp: missing account for occupancy")
	}
	if plan.DestinationTag == nil {
		return nil, fmt.Errorf("xrp: destinationTag required for occupancy (shared_memo)")
	}
	// Identity folds DestinationTag so same shared account + different tags are
	// distinguishable under shared-memo occupancy. Format: account#destination_tag:<n>
	id := fmt.Sprintf("%s#destination_tag:%d", acct, *plan.DestinationTag)
	return []Occupancy{{Kind: OccupancyXRPAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (xrpAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
