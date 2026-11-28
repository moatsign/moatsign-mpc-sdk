package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/btc"
	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
	"github.com/moatsign/moatsign-mpc-sdk/ltc"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
	"github.com/moatsign/moatsign-mpc-sdk/xrp"
)

type evmAdapter struct{}

func (evmAdapter) Name() string            { return "evm" }
func (evmAdapter) Profiles() []string      { return []string{"evm", "ethereum"} }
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
	prepared, err := evm.Prepare(plan)
	if err != nil {
		return err
	}
	return evm.VerifySigned(raw, prepared.ExpectedSender)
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
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("chain id mismatch: plan %q host %q", plan.ChainID, hostChainID)
	}
	_ = hostNetwork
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
	return plan.OwnerAddress != "" && plan.ToAddress != "" && plan.AmountSun != "" && plan.RefBlockHash != ""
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
func (tronAdapter) BindNetwork(_, _ string, _ []byte) error { return nil }
func (tronAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan tron.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	owner := strings.TrimSpace(plan.OwnerAddress)
	if owner == "" {
		return nil, fmt.Errorf("tron: missing owner for occupancy")
	}
	return []Occupancy{{Kind: OccupancyTRONAccount, Network: "", Identity: owner}}, nil
}
func (tronAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

type xrpAdapter struct{}

func (xrpAdapter) Name() string       { return "xrp" }
func (xrpAdapter) Profiles() []string { return []string{"xrp"} }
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
	return []Occupancy{{Kind: OccupancyXRPAccount, Network: strings.TrimSpace(plan.Network), Identity: acct}}, nil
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
func (cosmosAdapter) Address(pub []byte, _ string) (string, error) {
	return cosmos.AccAddressFromUncompressed(pub)
}
func (cosmosAdapter) BindNetwork(_, hostChainID string, body []byte) error {
	var plan cosmos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	if hostChainID != "" && plan.ChainID != hostChainID {
		return fmt.Errorf("cosmos: chain id mismatch plan %q host %q", plan.ChainID, hostChainID)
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
	return []Occupancy{{Kind: OccupancyCosmosAccount, Network: strings.TrimSpace(plan.ChainID), Identity: from}}, nil
}
func (cosmosAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func mapEVMInputs(in []evm.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{InputID: s.InputID, Payload: s.Payload, ExpectedSender: s.ExpectedSender, Path: s.Path, Scheme: s.Scheme, PayloadKind: s.PayloadKind}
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
	}
	if aliases[hostNetwork] == planNetwork || aliases[planNetwork] == hostNetwork {
		return nil
	}
	return fmt.Errorf("%s: network mismatch plan %q host %q", family, planNetwork, hostNetwork)
}
