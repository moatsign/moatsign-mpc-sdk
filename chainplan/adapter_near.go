package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/near"
)

type nearAdapter struct{}

func (nearAdapter) Name() string       { return "near" }
func (nearAdapter) Profiles() []string { return []string{"near"} }
func (nearAdapter) Algorithm() string  { return AlgorithmFrost }
func (nearAdapter) Scheme() string     { return SchemeEd25519 }
func (nearAdapter) Recognize(body []byte) bool {
	if len(body) == 0 || body[0] != '{' {
		return false
	}
	var probe map[string]any
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	schema, _ := probe["schema"].(string)
	net, _ := probe["network"].(string)
	net = strings.ToLower(strings.TrimSpace(net))
	if !strings.HasPrefix(net, "near-") {
		return false
	}
	// storage_deposit before FT — never treat ft_transfer / native as storage.
	if schema == near.StorageDepositPlanSchemaName || near.IsStorageDepositBody(body) {
		var plan near.StorageDepositPlan
		return json.Unmarshal(body, &plan) == nil && plan.SignerID != "" && plan.FTContract != "" && plan.PublicKey != "" && plan.Nonce != "" && plan.AttachedDeposit != ""
	}
	if schema == near.FTPlanSchemaName {
		var plan near.FTTransferPlan
		return json.Unmarshal(body, &plan) == nil && plan.SignerID != "" && plan.FTContract != "" && plan.ReceiverID != "" && plan.PublicKey != "" && plan.Nonce != ""
	}
	var plan near.TransferPlan
	if json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Schema == near.PlanSchemaName && plan.SignerID != "" && plan.ReceiverID != "" && plan.PublicKey != "" && plan.Nonce != ""
}
func (nearAdapter) Prepare(body []byte) ([]Input, error) {
	if nearIsStorageDeposit(body) {
		var plan near.StorageDepositPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		prepared, err := near.PrepareStorageDeposit(plan)
		if err != nil {
			return nil, err
		}
		return nearInputs(prepared.Inputs), nil
	}
	if nearIsFT(body) {
		var plan near.FTTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		prepared, err := near.PrepareFT(plan)
		if err != nil {
			return nil, err
		}
		return nearInputs(prepared.Inputs), nil
	}
	var plan near.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := near.Prepare(plan)
	if err != nil {
		return nil, err
	}
	return nearInputs(prepared.Inputs), nil
}
func (nearAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	ss := make([]near.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = near.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	if nearIsStorageDeposit(body) {
		var plan near.StorageDepositPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return near.AssembleStorageDeposit(plan, ss)
	}
	if nearIsFT(body) {
		var plan near.FTTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return near.AssembleFT(plan, ss)
	}
	var plan near.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	return near.Assemble(plan, ss)
}
func (nearAdapter) VerifySigned(raw, body []byte) error {
	if nearIsStorageDeposit(body) {
		var plan near.StorageDepositPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return near.VerifySignedStorageDeposit(raw, plan)
	}
	if nearIsFT(body) {
		var plan near.FTTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return near.VerifySignedFT(raw, plan)
	}
	var plan near.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return near.VerifySigned(raw, plan)
}
func (nearAdapter) Address(pub []byte, _ string) (string, error) {
	return near.AddressFromPubKey(pub)
}
func (nearAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	if nearIsStorageDeposit(body) {
		var plan near.StorageDepositPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return matchNearNetwork(hostNetwork, plan.Network)
	}
	if nearIsFT(body) {
		var plan near.FTTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return matchNearNetwork(hostNetwork, plan.Network)
	}
	var plan near.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchNearNetwork(hostNetwork, plan.Network)
}
func (nearAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	if nearIsStorageDeposit(body) {
		var plan near.StorageDepositPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		from := near.NormalizeAddress(plan.SignerID)
		if from == "" {
			return nil, fmt.Errorf("near: missing signer_id for occupancy")
		}
		pub := strings.TrimSpace(strings.ToLower(plan.PublicKey))
		if pub == "" {
			return nil, fmt.Errorf("near: missing public_key for occupancy")
		}
		id := near.OccupancyIdentityStorageDeposit(plan.SignerID, plan.FTContract, pub, plan.Nonce)
		return []Occupancy{{Kind: OccupancyNearAccessKey, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
	}
	if nearIsFT(body) {
		var plan near.FTTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		from := near.NormalizeAddress(plan.SignerID)
		if from == "" {
			return nil, fmt.Errorf("near: missing signer_id for occupancy")
		}
		pub := strings.TrimSpace(strings.ToLower(plan.PublicKey))
		if pub == "" {
			return nil, fmt.Errorf("near: missing public_key for occupancy")
		}
		nonce := strings.TrimSpace(plan.Nonce)
		// Same access_key+nonce occupancy as native — not looser.
		id := from + "#access_key:" + pub + "#nonce:" + nonce
		return []Occupancy{{Kind: OccupancyNearAccessKey, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
	}
	var plan near.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := near.NormalizeAddress(plan.SignerID)
	if from == "" {
		return nil, fmt.Errorf("near: missing signer_id for occupancy")
	}
	pub := strings.TrimSpace(strings.ToLower(plan.PublicKey))
	if pub == "" {
		return nil, fmt.Errorf("near: missing public_key for occupancy")
	}
	nonce := strings.TrimSpace(plan.Nonce)
	id := from + "#access_key:" + pub + "#nonce:" + nonce
	return []Occupancy{{Kind: OccupancyNearAccessKey, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}

func nearInputs(ins []near.SigningInput) []Input {
	out := make([]Input, len(ins))
	for i, in := range ins {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out
}

func nearIsFT(body []byte) bool {
	var probe map[string]any
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	schema, _ := probe["schema"].(string)
	return schema == near.FTPlanSchemaName
}

func nearIsStorageDeposit(body []byte) bool {
	return near.IsStorageDepositBody(body)
}
func (nearAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := near.NormalizeAddress(a), near.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func matchNearNetwork(hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" || planNetwork == "" {
		return nil
	}
	if !strings.HasPrefix(planNetwork, "near-") {
		return fmt.Errorf("near: plan network %q is not a near-* label", planNetwork)
	}
	if hostNetwork == planNetwork {
		return nil
	}
	if strings.Contains(hostNetwork, planNetwork) || strings.Contains(planNetwork, hostNetwork) {
		return nil
	}
	aliases := map[string]string{
		"near": "near-mainnet", "near_mainnet": "near-mainnet", "near-mainnet": "near-mainnet", "mainnet": "near-mainnet",
		"near_testnet": "near-testnet", "near-testnet": "near-testnet", "testnet": "near-testnet",
		"near_local": "near-local", "near-local": "near-local", "local": "near-local", "localnet": "near-local",
	}
	hn := aliases[hostNetwork]
	pn := aliases[planNetwork]
	if hn == "" {
		hn = hostNetwork
	}
	if pn == "" {
		pn = planNetwork
	}
	if hn == pn {
		return nil
	}
	return fmt.Errorf("near: network mismatch plan %q host %q", planNetwork, hostNetwork)
}
