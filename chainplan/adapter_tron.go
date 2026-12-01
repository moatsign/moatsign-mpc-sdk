package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/tron"
)

type tronAdapter struct{}

func (tronAdapter) Name() string       { return "tron" }
func (tronAdapter) Profiles() []string { return []string{"tron"} }
func (tronAdapter) Algorithm() string  { return AlgorithmECDSA }
func (tronAdapter) Scheme() string     { return SchemeSecp256k1 }
func (tronAdapter) Recognize(body []byte) bool {
	var plan tron.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	if plan.OwnerAddress == "" || plan.AmountSun == "" || plan.RefBlockHash == "" {
		return false
	}
	kind := strings.TrimSpace(plan.PlanKind)
	if kind == "" {
		kind = tron.PlanKindNative
	}
	switch kind {
	case tron.PlanKindFreezeBalanceV2, tron.PlanKindUnfreezeBalanceV2:
		return plan.ToAddress == ""
	case tron.PlanKindWithdrawExpireUnfreeze:
		return plan.ToAddress == "" && plan.AmountSun == "0"
	case tron.PlanKindNative, tron.PlanKindTRC20Transfer, tron.PlanKindEnergyDelegation, tron.PlanKindUndelegateResource:
		return plan.ToAddress != ""
	default:
		return false
	}
}
func (tronAdapter) Prepare(body []byte) ([]Input, error) {
	var plan tron.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := tron.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (tronAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan tron.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ts := make([]tron.Signature, len(sigs))
	for i, s := range sigs {
		ts[i] = tron.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return tron.Assemble(plan, ts)
}
func (tronAdapter) VerifySigned(raw, body []byte) error {
	var plan tron.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return tron.VerifySigned(raw, plan)
}
func (tronAdapter) Address(pub []byte, _ string) (string, error) {
	return tron.AddressFromUncompressed(pub)
}
func (tronAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan tron.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	planNet := strings.TrimSpace(plan.Network)
	hostNetwork = strings.TrimSpace(hostNetwork)
	if hostNetwork == "" {
		return fmt.Errorf("tron: host network required")
	}
	if planNet == "" {
		return fmt.Errorf("tron: plan network required")
	}
	if !strings.EqualFold(planNet, hostNetwork) {
		return fmt.Errorf("tron: network mismatch plan %q host %q", planNet, hostNetwork)
	}
	return nil
}
func (tronAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan tron.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	owner := strings.TrimSpace(plan.OwnerAddress)
	if owner == "" {
		return nil, fmt.Errorf("tron: missing owner for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	kind := strings.TrimSpace(plan.PlanKind)
	if kind == "" {
		kind = tron.PlanKindNative
	}
	// Stake/ops identities must not collapse to plain owner (must not confuse with transfer/trc20).
	switch kind {
	case tron.PlanKindEnergyDelegation:
		to := strings.TrimSpace(plan.ToAddress)
		if to == "" {
			return nil, fmt.Errorf("tron: energy_delegation missing to for occupancy")
		}
		return []Occupancy{{Kind: OccupancyTRONAccount, Network: net, Identity: fmt.Sprintf("%s#energy_delegation:%s", owner, to)}}, nil
	case tron.PlanKindFreezeBalanceV2:
		return []Occupancy{{Kind: OccupancyTRONAccount, Network: net, Identity: owner + "#freeze_balance_v2"}}, nil
	case tron.PlanKindUndelegateResource:
		to := strings.TrimSpace(plan.ToAddress)
		if to == "" {
			return nil, fmt.Errorf("tron: undelegate_resource missing to for occupancy")
		}
		return []Occupancy{{Kind: OccupancyTRONAccount, Network: net, Identity: fmt.Sprintf("%s#undelegate_resource:%s", owner, to)}}, nil
	case tron.PlanKindUnfreezeBalanceV2:
		return []Occupancy{{Kind: OccupancyTRONAccount, Network: net, Identity: owner + "#unfreeze_balance_v2"}}, nil
	case tron.PlanKindWithdrawExpireUnfreeze:
		return []Occupancy{{Kind: OccupancyTRONAccount, Network: net, Identity: owner + "#withdraw_expire_unfreeze"}}, nil
	}
	return []Occupancy{{Kind: OccupancyTRONAccount, Network: net, Identity: owner}}, nil
}
func (tronAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
