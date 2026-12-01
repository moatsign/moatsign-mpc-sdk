package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/solana"
)

type solanaAdapter struct{}

func (solanaAdapter) Name() string       { return "solana" }
func (solanaAdapter) Profiles() []string { return []string{"solana"} }
func (solanaAdapter) Algorithm() string  { return AlgorithmFrost }
func (solanaAdapter) Scheme() string     { return SchemeEd25519 }
func (solanaAdapter) Recognize(body []byte) bool {
	if len(body) == 0 || body[0] != '{' {
		return false
	}
	kind := solanaPlanKind(body)
	switch kind {
	case solana.PlanKindSPLTransfer:
		var plan solana.SPLTransferPlan
		return json.Unmarshal(body, &plan) == nil && plan.FeePayerPubKey != "" && plan.Mint != "" && plan.Amount > 0
	case solana.PlanKindSPLWithdrawal:
		var plan solana.SPLWithdrawalPlan
		return json.Unmarshal(body, &plan) == nil && plan.FeePayerPubKey != "" && plan.Mint != "" && plan.Amount > 0
	case solana.PlanKindATACreate:
		var plan solana.ATACreatePlan
		return json.Unmarshal(body, &plan) == nil && plan.FeePayerPubKey != "" && plan.Mint != "" && plan.ATA != ""
	case solana.PlanKindATAClose:
		var plan solana.ATAClosePlan
		return json.Unmarshal(body, &plan) == nil && plan.FeePayerPubKey != "" && plan.ATA != "" && plan.Mint != ""
	}
	var plan solana.TransferPlan
	if json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.RecentBlockhash != "" && plan.FeePayerPubKey != "" && plan.RecipientPubKey != "" && plan.Lamports > 0
}
func (solanaAdapter) Prepare(body []byte) ([]Input, error) {
	switch solanaPlanKind(body) {
	case solana.PlanKindSPLTransfer:
		var plan solana.SPLTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		prepared, err := solana.PrepareSPL(plan)
		if err != nil {
			return nil, err
		}
		return solanaInputs(prepared.Inputs), nil
	case solana.PlanKindSPLWithdrawal:
		var plan solana.SPLWithdrawalPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		prepared, err := solana.PrepareSPLWithdrawal(plan)
		if err != nil {
			return nil, err
		}
		return solanaInputs(prepared.Inputs), nil
	case solana.PlanKindATACreate:
		var plan solana.ATACreatePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		prepared, err := solana.PrepareATACreate(plan)
		if err != nil {
			return nil, err
		}
		return solanaInputs(prepared.Inputs), nil
	case solana.PlanKindATAClose:
		var plan solana.ATAClosePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		prepared, err := solana.PrepareATAClose(plan)
		if err != nil {
			return nil, err
		}
		return solanaInputs(prepared.Inputs), nil
	}
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := solana.Prepare(plan)
	if err != nil {
		return nil, err
	}
	return solanaInputs(prepared.Inputs), nil
}
func (solanaAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	ss := make([]solana.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = solana.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	switch solanaPlanKind(body) {
	case solana.PlanKindSPLTransfer:
		var plan solana.SPLTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return solana.AssembleSPL(plan, ss)
	case solana.PlanKindSPLWithdrawal:
		var plan solana.SPLWithdrawalPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return solana.AssembleSPLWithdrawal(plan, ss)
	case solana.PlanKindATACreate:
		var plan solana.ATACreatePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return solana.AssembleATACreate(plan, ss)
	case solana.PlanKindATAClose:
		var plan solana.ATAClosePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return solana.AssembleATAClose(plan, ss)
	}
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	return solana.Assemble(plan, ss)
}
func (solanaAdapter) VerifySigned(raw, body []byte) error {
	switch solanaPlanKind(body) {
	case solana.PlanKindSPLTransfer:
		var plan solana.SPLTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return solana.VerifySignedSPL(raw, plan)
	case solana.PlanKindSPLWithdrawal:
		var plan solana.SPLWithdrawalPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return solana.VerifySignedSPLWithdrawal(raw, plan)
	case solana.PlanKindATACreate:
		var plan solana.ATACreatePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return solana.VerifySignedATACreate(raw, plan)
	case solana.PlanKindATAClose:
		var plan solana.ATAClosePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return solana.VerifySignedATAClose(raw, plan)
	}
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return solana.VerifySigned(raw, plan)
}
func (solanaAdapter) Address(pub []byte, _ string) (string, error) {
	return solana.AddressFromPubKey(pub)
}
func (solanaAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	switch solanaPlanKind(body) {
	case solana.PlanKindSPLTransfer:
		var plan solana.SPLTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return matchSolanaNetwork(hostNetwork, plan.Network)
	case solana.PlanKindSPLWithdrawal:
		var plan solana.SPLWithdrawalPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return matchSolanaNetwork(hostNetwork, plan.Network)
	case solana.PlanKindATACreate:
		var plan solana.ATACreatePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return matchSolanaNetwork(hostNetwork, plan.Network)
	case solana.PlanKindATAClose:
		var plan solana.ATAClosePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return matchSolanaNetwork(hostNetwork, plan.Network)
	}
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchSolanaNetwork(hostNetwork, plan.Network)
}
func (solanaAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	switch solanaPlanKind(body) {
	case solana.PlanKindSPLTransfer:
		var plan solana.SPLTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return solanaOccupancyAccounts(plan.Network, plan.FeePayerPubKey, plan.SourceATA, plan.DestinationATA)
	case solana.PlanKindSPLWithdrawal:
		var plan solana.SPLWithdrawalPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return solanaOccupancyAccounts(plan.Network, plan.FeePayerPubKey, plan.SourceATA, plan.DestinationATA)
	case solana.PlanKindATACreate:
		var plan solana.ATACreatePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return solanaOccupancyAccounts(plan.Network, plan.FeePayerPubKey, plan.ATA)
	case solana.PlanKindATAClose:
		var plan solana.ATAClosePlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return solanaOccupancyAccounts(plan.Network, plan.FeePayerPubKey, plan.ATA, plan.Destination)
	}
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	return solanaOccupancyAccounts(plan.Network, plan.FeePayerPubKey, plan.RecipientPubKey)
}

func solanaPlanKind(body []byte) string {
	var probe map[string]any
	if json.Unmarshal(body, &probe) != nil {
		return ""
	}
	kind, _ := probe["planKind"].(string)
	return kind
}

func solanaIsSPL(body []byte) bool {
	kind := solanaPlanKind(body)
	return kind == solana.PlanKindSPLTransfer ||
		kind == solana.PlanKindSPLWithdrawal ||
		kind == solana.PlanKindATACreate ||
		kind == solana.PlanKindATAClose
}

func solanaInputs(in []solana.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{InputID: s.InputID, Payload: s.Payload, ExpectedSender: s.ExpectedSender, Scheme: s.Scheme, PayloadKind: s.PayloadKind}
	}
	return out
}

func solanaOccupancyAccounts(network, feePayer string, extras ...string) ([]Occupancy, error) {
	fee := strings.TrimSpace(feePayer)
	if fee == "" {
		return nil, fmt.Errorf("solana: missing fee payer for occupancy")
	}
	net := strings.TrimSpace(network)
	out := []Occupancy{{Kind: OccupancySolanaAccount, Network: net, Identity: fee}}
	seen := map[string]bool{fee: true}
	for _, e := range extras {
		id := strings.TrimSpace(e)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, Occupancy{Kind: OccupancySolanaAccount, Network: net, Identity: id})
	}
	return out, nil
}
func (solanaAdapter) AddressesEqual(a, b, _ string) bool {
	// Base58 pubkeys are case-sensitive.
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

func matchSolanaNetwork(hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" {
		return fmt.Errorf("solana: host network required")
	}
	if planNetwork == "" {
		return fmt.Errorf("solana: plan network required")
	}
	if hostNetwork == planNetwork {
		return nil
	}
	aliases := map[string]string{
		"solana": "mainnet", "solana_mainnet": "mainnet", "solana-mainnet": "mainnet", "mainnet-beta": "mainnet",
		"solana_testnet": "testnet", "solana-testnet": "testnet",
		"solana_devnet": "devnet", "solana-devnet": "devnet",
		"solana_local": "localnet", "solana-local": "localnet", "local": "localnet",
	}
	if aliases[hostNetwork] == planNetwork || aliases[planNetwork] == hostNetwork {
		return nil
	}
	if aliases[hostNetwork] != "" && aliases[hostNetwork] == aliases[planNetwork] {
		return nil
	}
	return fmt.Errorf("solana: network mismatch plan %q host %q", planNetwork, hostNetwork)
}
