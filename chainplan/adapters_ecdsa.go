package chainplan

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/bch"
	"github.com/moatsign/moatsign-mpc-sdk/btc"
	"github.com/moatsign/moatsign-mpc-sdk/celestia"
	"github.com/moatsign/moatsign-mpc-sdk/ckb"
	"github.com/moatsign/moatsign-mpc-sdk/conflux"
	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
	"github.com/moatsign/moatsign-mpc-sdk/dash"
	"github.com/moatsign/moatsign-mpc-sdk/doge"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
	"github.com/moatsign/moatsign-mpc-sdk/filecoin"
	"github.com/moatsign/moatsign-mpc-sdk/kaspa"
	"github.com/moatsign/moatsign-mpc-sdk/ltc"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
	"github.com/moatsign/moatsign-mpc-sdk/xrp"
)

type evmAdapter struct{}

func (evmAdapter) Name() string            { return "evm" }
func (evmAdapter) Profiles() []string {
	// evm-deposit: signer-sim DefaultDepositProfile alias (same encoding as evm).
	return []string{"evm", "ethereum", "evm-deposit"}
}
func (evmAdapter) Algorithm() string       { return AlgorithmECDSA }
func (evmAdapter) Scheme() string          { return SchemeSecp256k1 }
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

type btcAdapter struct{}

func (btcAdapter) Name() string       { return "btc" }
func (btcAdapter) Profiles() []string { return []string{"btc", "bitcoin"} }
func (btcAdapter) Algorithm() string  { return AlgorithmECDSA }
func (btcAdapter) Scheme() string     { return SchemeSecp256k1 }
func (btcAdapter) Recognize(body []byte) bool {
	var plan btc.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (btcAdapter) Prepare(body []byte) ([]Input, error) {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := btc.Prepare(plan)
	if err != nil {
		return nil, err
	}
	return mapBTCInputs(prepared.Inputs), nil
}
func (btcAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	return btc.Assemble(plan, toBTCSigs(sigs))
}
func (btcAdapter) VerifySigned(raw, body []byte) error {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return btc.VerifySigned(raw, plan)
}
func (btcAdapter) Address(pub []byte, network string) (string, error) {
	return btc.P2WPKHAddressFromUncompressed(pub, network)
}
func (btcAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("btc", hostNetwork, plan.Network)
}
func (btcAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("btc: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("btc: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("btc: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyBTCOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (btcAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(a, b)
}

type ltcAdapter struct{}

func (ltcAdapter) Name() string       { return "ltc" }
func (ltcAdapter) Profiles() []string { return []string{"ltc", "litecoin"} }
func (ltcAdapter) Algorithm() string  { return AlgorithmECDSA }
func (ltcAdapter) Scheme() string     { return SchemeSecp256k1 }
func (ltcAdapter) Recognize(body []byte) bool {
	var plan ltc.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (ltcAdapter) Prepare(body []byte) ([]Input, error) {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := ltc.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (ltcAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ls := make([]ltc.Signature, len(sigs))
	for i, s := range sigs {
		ls[i] = ltc.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return ltc.Assemble(plan, ls)
}
func (ltcAdapter) VerifySigned(raw, body []byte) error {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return ltc.VerifySigned(raw, plan)
}
func (ltcAdapter) Address(pub []byte, network string) (string, error) {
	return ltc.P2WPKHAddressFromUncompressed(pub, network)
}
func (ltcAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("ltc", hostNetwork, plan.Network)
}
func (ltcAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan ltc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("ltc: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("ltc: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("ltc: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyLTCOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (ltcAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(a, b)
}

type dashAdapter struct{}

func (dashAdapter) Name() string       { return "dash" }
func (dashAdapter) Profiles() []string { return []string{"dash"} }
func (dashAdapter) Algorithm() string  { return AlgorithmECDSA }
func (dashAdapter) Scheme() string     { return SchemeSecp256k1 }
func (dashAdapter) Recognize(body []byte) bool {
	var plan dash.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (dashAdapter) Prepare(body []byte) ([]Input, error) {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := dash.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (dashAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ds := make([]dash.Signature, len(sigs))
	for i, s := range sigs {
		ds[i] = dash.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return dash.Assemble(plan, ds)
}
func (dashAdapter) VerifySigned(raw, body []byte) error {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return dash.VerifySigned(raw, plan)
}
func (dashAdapter) Address(pub []byte, network string) (string, error) {
	return dash.P2PKHAddressFromUncompressed(pub, network)
}
func (dashAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("dash", hostNetwork, plan.Network)
}
func (dashAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan dash.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("dash: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("dash: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("dash: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyDashOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (dashAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return a == b
}

type bchAdapter struct{}

func (bchAdapter) Name() string       { return "bch" }
func (bchAdapter) Profiles() []string { return []string{"bch", "bitcoincash"} }
func (bchAdapter) Algorithm() string  { return AlgorithmECDSA }
func (bchAdapter) Scheme() string     { return SchemeSecp256k1 }
func (bchAdapter) Recognize(body []byte) bool {
	var plan bch.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (bchAdapter) Prepare(body []byte) ([]Input, error) {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := bch.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (bchAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	bs := make([]bch.Signature, len(sigs))
	for i, s := range sigs {
		bs[i] = bch.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return bch.Assemble(plan, bs)
}
func (bchAdapter) VerifySigned(raw, body []byte) error {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return bch.VerifySigned(raw, plan)
}
func (bchAdapter) Address(pub []byte, network string) (string, error) {
	return bch.P2PKHAddressFromUncompressed(pub, network)
}
func (bchAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("bch", hostNetwork, plan.Network)
}
func (bchAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan bch.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("bch: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("bch: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("bch: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyBCHOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (bchAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(a, b)
}

type dogeAdapter struct{}

func (dogeAdapter) Name() string       { return "doge" }
func (dogeAdapter) Profiles() []string { return []string{"doge", "dogecoin"} }
func (dogeAdapter) Algorithm() string  { return AlgorithmECDSA }
func (dogeAdapter) Scheme() string     { return SchemeSecp256k1 }
func (dogeAdapter) Recognize(body []byte) bool {
	var plan doge.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (dogeAdapter) Prepare(body []byte) ([]Input, error) {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := doge.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (dogeAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ds := make([]doge.Signature, len(sigs))
	for i, s := range sigs {
		ds[i] = doge.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return doge.Assemble(plan, ds)
}
func (dogeAdapter) VerifySigned(raw, body []byte) error {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return doge.VerifySigned(raw, plan)
}
func (dogeAdapter) Address(pub []byte, network string) (string, error) {
	return doge.P2PKHAddressFromUncompressed(pub, network)
}
func (dogeAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("doge", hostNetwork, plan.Network)
}
func (dogeAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan doge.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("doge: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("doge: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("doge: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyDogeOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (dogeAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return a == b
}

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
	if planNet == "" || hostNetwork == "" {
		return nil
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

type xrpAdapter struct{}

func (xrpAdapter) Name() string { return "xrp" }
func (xrpAdapter) Profiles() []string {
	// xrpl: Hub code alias (KnownAddressEncodings family xrpl).
	return []string{"xrp", "xrpl"}
}
func (xrpAdapter) Algorithm() string  { return AlgorithmECDSA }
func (xrpAdapter) Scheme() string     { return SchemeSecp256k1 }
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
	if plan.Network == "" || hostNetwork == "" {
		return nil
	}
	if !strings.EqualFold(plan.Network, hostNetwork) {
		return fmt.Errorf("xrp: network mismatch plan %q host %q", plan.Network, hostNetwork)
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
	hrp := cosmos.HRPFromNetwork(network)
	return cosmos.AccAddressFromUncompressedHRP(hrp, pub)
}
func (cosmosAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan cosmos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("cosmos: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
	}
	// Optional HRP binding when host network label is set (default cosmos).
	// Celestia uses HRP celestia; plumbing is available via cosmos Bech32HRP.
	if strings.TrimSpace(hostNetwork) != "" {
		hostHRP := cosmos.HRPFromNetwork(hostNetwork)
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

type kaspaAdapter struct{}

func (kaspaAdapter) Name() string       { return "kaspa" }
func (kaspaAdapter) Profiles() []string { return []string{"kaspa"} }
func (kaspaAdapter) Algorithm() string  { return AlgorithmECDSA }
func (kaspaAdapter) Scheme() string     { return SchemeSecp256k1 }
func (kaspaAdapter) Recognize(body []byte) bool {
	var plan kaspa.UTXOPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Schema == kaspa.PlanSchemaName && plan.Network != "" && len(plan.Inputs) > 0 &&
		plan.RecipientAddress != "" && plan.TargetSompi > 0
}
func (kaspaAdapter) Prepare(body []byte) ([]Input, error) {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := kaspa.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (kaspaAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ks := make([]kaspa.Signature, len(sigs))
	for i, s := range sigs {
		ks[i] = kaspa.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return kaspa.Assemble(plan, ks)
}
func (kaspaAdapter) VerifySigned(raw, body []byte) error {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return kaspa.VerifySigned(raw, plan)
}
func (kaspaAdapter) Address(pub []byte, network string) (string, error) {
	return kaspa.ECDSAAddressFromUncompressed(pub, network)
}
func (kaspaAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("kaspa", hostNetwork, plan.Network)
}
func (kaspaAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan kaspa.UTXOPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("kaspa: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Index)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("kaspa: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("kaspa: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyKaspaOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (kaspaAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

type ckbAdapter struct{}

func (ckbAdapter) Name() string       { return "ckb" }
func (ckbAdapter) Profiles() []string { return []string{"ckb"} }
func (ckbAdapter) Algorithm() string  { return AlgorithmECDSA }
func (ckbAdapter) Scheme() string     { return SchemeSecp256k1 }
func (ckbAdapter) Recognize(body []byte) bool {
	var plan ckb.CellPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Schema == ckb.PlanSchemaName && plan.Network != "" && len(plan.Inputs) > 0 &&
		plan.RecipientAddress != "" && plan.TargetShannon != ""
}
func (ckbAdapter) Prepare(body []byte) ([]Input, error) {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := ckb.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (ckbAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]ckb.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = ckb.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return ckb.Assemble(plan, cs)
}
func (ckbAdapter) VerifySigned(raw, body []byte) error {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return ckb.VerifySigned(raw, plan)
}
func (ckbAdapter) Address(pub []byte, network string) (string, error) {
	return ckb.SecpBlake160AddressFromUncompressed(pub, network)
}
func (ckbAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("ckb", hostNetwork, plan.Network)
}
func (ckbAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan ckb.CellPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("ckb: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxHash, in.Index)
		if strings.TrimSpace(in.TxHash) == "" {
			return nil, fmt.Errorf("ckb: input %d missing tx_hash", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("ckb: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyCKBOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (ckbAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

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
		return nil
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
		return nil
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

type celestiaAdapter struct{}

func (celestiaAdapter) Name() string       { return "celestia" }
func (celestiaAdapter) Profiles() []string { return []string{"celestia"} }
func (celestiaAdapter) Algorithm() string  { return AlgorithmECDSA }
func (celestiaAdapter) Scheme() string     { return SchemeSecp256k1 }
func (celestiaAdapter) Recognize(body []byte) bool {
	var plan celestia.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	from := strings.TrimSpace(plan.FromAddress)
	return plan.ChainID != "" && strings.HasPrefix(from, "celestia1") && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (celestiaAdapter) Prepare(body []byte) ([]Input, error) {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := celestia.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Path: in.Path, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (celestiaAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	cs := make([]celestia.Signature, len(sigs))
	for i, s := range sigs {
		cs[i] = celestia.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return celestia.Assemble(plan, cs)
}
func (celestiaAdapter) VerifySigned(raw, body []byte) error {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return celestia.VerifySigned(raw, plan)
}
func (celestiaAdapter) Address(pub []byte, network string) (string, error) {
	return celestia.AddressFromUncompressed(pub, network)
}
func (celestiaAdapter) BindNetwork(hostNetwork, hostChainID string, body []byte) error {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("celestia: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil
	}
	if strings.HasPrefix(from, "cosmos1") {
		return fmt.Errorf("celestia: cosmos1 address rejected")
	}
	hostNetwork = strings.TrimSpace(hostNetwork)
	if hostNetwork == "" {
		hostNetwork = "celestia"
	}
	hrp := celestia.HRPFromNetwork(hostNetwork)
	if hrp != celestia.Bech32HRP {
		return fmt.Errorf("celestia: host network %q maps to hrp %q, want celestia", hostNetwork, hrp)
	}
	if _, err := celestia.DecodeAccAddress(from); err != nil {
		return fmt.Errorf("celestia: fromAddress: %w", err)
	}
	return nil
}
func (celestiaAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan celestia.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("celestia: missing from for occupancy")
	}
	memo := strings.TrimSpace(plan.Memo)
	if memo == "" {
		return nil, fmt.Errorf("celestia: memo required for occupancy (shared_memo)")
	}
	id := fmt.Sprintf("%s#memo:%s", from, memo)
	return []Occupancy{{Kind: OccupancyCelestiaAccount, Network: strings.TrimSpace(plan.ChainID), Identity: id}}, nil
}
func (celestiaAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func mapEVMInputs(in []evm.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{
			InputID:        s.InputID,
			Payload:        s.Payload,
			ExpectedSender: s.ExpectedSender,
			KeyRef:         s.KeyRef,
			Path:           s.Path,
			ExpectedPubKey: append([]byte(nil), s.ExpectedPubKey...),
			Scheme:         s.Scheme,
			PayloadKind:    s.PayloadKind,
		}
	}
	return out
}
func toEVMSigs(sigs []Signature) []evm.Signature {
	out := make([]evm.Signature, len(sigs))
	for i, s := range sigs {
		out[i] = evm.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return out
}
func mapBTCInputs(in []btc.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{InputID: s.InputID, Payload: s.Payload, ExpectedSender: s.ExpectedSender, Path: s.Path, Scheme: s.Scheme, PayloadKind: s.PayloadKind}
	}
	return out
}
func toBTCSigs(sigs []Signature) []btc.Signature {
	out := make([]btc.Signature, len(sigs))
	for i, s := range sigs {
		out[i] = btc.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return out
}

func matchUTXONetwork(family, hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" || planNetwork == "" {
		return nil
	}
	if hostNetwork == planNetwork {
		return nil
	}
	// Allow host labels like "btc-regtest" / "bitcoin_regtest" to match plan "regtest".
	if strings.Contains(hostNetwork, planNetwork) || strings.Contains(planNetwork, hostNetwork) {
		return nil
	}
	aliases := map[string]string{
		"bitcoin": "mainnet", "btc": "mainnet",
		"bitcoin_testnet": "testnet", "btc_testnet": "testnet",
		"bitcoin_regtest": "regtest", "btc_regtest": "regtest",
		"litecoin": "mainnet", "ltc": "mainnet",
		"litecoin_testnet": "testnet", "ltc_testnet": "testnet",
		"litecoin_regtest": "regtest", "ltc_regtest": "regtest",
		"dash": "mainnet", "dash_mainnet": "mainnet",
		"dash_testnet": "testnet", "dash_regtest": "regtest",
		"bitcoincash": "mainnet", "bch": "mainnet", "bch_mainnet": "mainnet",
		"bitcoincash_testnet": "testnet", "bch_testnet": "testnet",
		"bitcoincash_regtest": "regtest", "bch_regtest": "regtest",
		"dogecoin": "mainnet", "doge": "mainnet", "doge_mainnet": "mainnet",
		"dogecoin_testnet": "testnet", "doge_testnet": "testnet",
		"dogecoin_regtest": "regtest", "doge_regtest": "regtest",
		"kaspa": "mainnet", "kaspa_mainnet": "mainnet",
		"kaspa_testnet": "testnet", "kaspa_tn10": "testnet", "kaspa_testnet_10": "testnet", "kaspatest": "testnet",
		"ckb": "mainnet", "ckb_mainnet": "mainnet",
		"ckb_pudge": "pudge", "ckb_testnet": "pudge", "pudge": "pudge", "ckt": "pudge",
	}
	if aliases[hostNetwork] == planNetwork || aliases[planNetwork] == hostNetwork {
		return nil
	}
	return fmt.Errorf("%s: network mismatch plan %q host %q", family, planNetwork, hostNetwork)
}
