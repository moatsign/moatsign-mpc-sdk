package chainplan

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
)

type evmAdapter struct{}

func (evmAdapter) Name() string { return "evm" }
func (evmAdapter) Profiles() []string {
	// evm-deposit: signer-sim DefaultDepositProfile alias (same encoding as evm).
	return []string{"evm", "ethereum", "evm-deposit"}
}
func (evmAdapter) Algorithm() string { return AlgorithmECDSA }
func (evmAdapter) Scheme() string    { return SchemeSecp256k1 }
func (evmAdapter) Recognize(body []byte) bool {
	var plan evm.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.ChainID != "" && plan.From != "" && plan.To != "" && plan.Gas != 0 && plan.Kind != ""
}
func (evmAdapter) Prepare(body []byte) ([]Input, error) {
	var plan evm.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := evm.Prepare(plan)
	if err != nil {
		return nil, err
	}
	return mapEVMInputs(prepared.Inputs), nil
}
func (evmAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan evm.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	return evm.Assemble(plan, toEVMSigs(sigs))
}
func (evmAdapter) VerifySigned(raw, body []byte) error {
	var plan evm.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return evm.VerifySignedPlan(raw, plan)
}
func (evmAdapter) Address(pub []byte, _ string) (string, error) {
	pk, err := crypto.UnmarshalPubkey(pub)
	if err != nil {
		return "", err
	}
	return crypto.PubkeyToAddress(*pk).Hex(), nil
}
func (a evmAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan evm.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	hostChainID = strings.TrimSpace(hostChainID)
	if hostChainID == "" {
		return errors.New("evm: host chain id required")
	}
	if plan.ChainID != hostChainID {
		return fmt.Errorf("chain id mismatch: plan %q host %q", plan.ChainID, hostChainID)
	}
	_ = hostNetwork // EVM identity is chain id; network label is advisory.
	return nil
}
func (evmAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan evm.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := common.HexToAddress(plan.From)
	if from == (common.Address{}) {
		return nil, fmt.Errorf("evm: missing from for occupancy")
	}
	net := strings.TrimSpace(plan.ChainID)
	if net == "" {
		return nil, fmt.Errorf("evm: missing chainId for occupancy")
	}
	return []Occupancy{{Kind: OccupancyEVMAccount, Network: net, Identity: strings.ToLower(from.Hex())}}, nil
}
func (evmAdapter) AddressesEqual(a, b, _ string) bool {
	aa, bb := common.HexToAddress(a), common.HexToAddress(b)
	if aa == (common.Address{}) || bb == (common.Address{}) {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return aa == bb
}
