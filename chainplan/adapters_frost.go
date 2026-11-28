package chainplan

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/solana"
	"github.com/moatsign/moatsign-mpc-sdk/sui"
	"github.com/moatsign/moatsign-mpc-sdk/ton"
)

type solanaAdapter struct{}

func (solanaAdapter) Name() string       { return "solana" }
func (solanaAdapter) Profiles() []string { return []string{"solana"} }
func (solanaAdapter) Algorithm() string  { return AlgorithmFrost }
func (solanaAdapter) Scheme() string     { return SchemeEd25519 }
func (solanaAdapter) Recognize(body []byte) bool {
	var plan solana.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.RecentBlockhash != "" && plan.FeePayerPubKey != "" && plan.RecipientPubKey != "" && plan.Lamports > 0
}
func (solanaAdapter) Prepare(body []byte) ([]Input, error) {
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := solana.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (solanaAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]solana.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = solana.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return solana.Assemble(plan, ss)
}
func (solanaAdapter) VerifySigned(raw, body []byte) error {
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return solana.VerifySigned(raw, plan)
}
func (solanaAdapter) Address(pub []byte, _ string) (string, error) {
	return solana.AddressFromPubKey(pub)
}
func (solanaAdapter) BindNetwork(_, _ string, _ []byte) error { return nil }
func (solanaAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan solana.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	fee := strings.TrimSpace(plan.FeePayerPubKey)
	recip := strings.TrimSpace(plan.RecipientPubKey)
	if fee == "" {
		return nil, fmt.Errorf("solana: missing fee payer for occupancy")
	}
	// SystemProgram transfer: fee payer (signer+writable) and recipient (writable).
	out := []Occupancy{{Kind: OccupancySolanaAccount, Network: "", Identity: fee}}
	if recip != "" && recip != fee {
		out = append(out, Occupancy{Kind: OccupancySolanaAccount, Network: "", Identity: recip})
	}
	return out, nil
}
func (solanaAdapter) AddressesEqual(a, b, _ string) bool {
	// Base58 pubkeys are case-sensitive.
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

type tonAdapter struct{}

func (tonAdapter) Name() string       { return "ton" }
func (tonAdapter) Profiles() []string { return []string{"ton"} }
func (tonAdapter) Algorithm() string  { return AlgorithmFrost }
func (tonAdapter) Scheme() string     { return SchemeEd25519 }
func (tonAdapter) Recognize(body []byte) bool {
	var plan ton.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.FromAddress != "" && plan.ToAddress != "" && plan.AmountNanoTON > 0 && plan.SigningPubKeyHex != ""
}
func (tonAdapter) Prepare(body []byte) ([]Input, error) {
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := ton.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (tonAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ts := make([]ton.Signature, len(sigs))
	for i, s := range sigs {
		ts[i] = ton.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return ton.Assemble(plan, ts)
}
func (tonAdapter) VerifySigned(raw, body []byte) error {
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return ton.VerifySigned(raw, plan)
}
func (tonAdapter) Address(pub []byte, network string) (string, error) {
	netID := ton.NetworkGlobalIDTestnet
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "mainnet", "ton-mainnet":
		netID = ton.NetworkGlobalIDMainnet
	case "testnet", "ton-testnet", "localnet", "ton-local", "":
		netID = ton.NetworkGlobalIDTestnet
	default:
		if n, err := strconv.ParseInt(network, 10, 32); err == nil {
			netID = int32(n)
		}
	}
	return ton.AddressFromPubKey(pub, netID)
}
func (tonAdapter) BindNetwork(_, _ string, _ []byte) error { return nil }
func (tonAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := ton.NormalizeAddress(plan.FromAddress)
	if from == "" {
		from = strings.TrimSpace(plan.FromAddress)
	}
	if from == "" {
		return nil, fmt.Errorf("ton: missing from for occupancy")
	}
	return []Occupancy{{Kind: OccupancyTONAccount, Network: "", Identity: from}}, nil
}
func (tonAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := ton.NormalizeAddress(a), ton.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

type suiAdapter struct{}

func (suiAdapter) Name() string       { return "sui" }
func (suiAdapter) Profiles() []string { return []string{"sui"} }
func (suiAdapter) Algorithm() string  { return AlgorithmFrost }
func (suiAdapter) Scheme() string     { return SchemeEd25519 }
func (suiAdapter) Recognize(body []byte) bool {
	var plan sui.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Sender != "" && plan.Recipient != "" && plan.Amount != "" && plan.GasObjectID != "" && plan.SigningPubKeyHex != ""
}
func (suiAdapter) Prepare(body []byte) ([]Input, error) {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := sui.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (suiAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]sui.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = sui.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return sui.Assemble(plan, ss)
}
func (suiAdapter) VerifySigned(raw, body []byte) error {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return sui.VerifySigned(raw, plan)
}
func (suiAdapter) Address(pub []byte, _ string) (string, error) {
	return sui.AddressFromPubKey(pub)
}
func (suiAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	if plan.Network == "" || hostNetwork == "" {
		return nil
	}
	if !strings.EqualFold(plan.Network, hostNetwork) {
		return fmt.Errorf("sui: network mismatch plan %q host %q", plan.Network, hostNetwork)
	}
	return nil
}
func (suiAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan sui.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	obj := sui.NormalizeAddress(plan.GasObjectID)
	if obj == "" {
		obj = strings.ToLower(strings.TrimSpace(plan.GasObjectID))
	}
	if obj == "" {
		return nil, fmt.Errorf("sui: missing gas object for occupancy")
	}
	// Conflict on stable object ID only: changing GasVersion must not bypass
	// an open claim. Version/digest stay on the frozen plan for VerifySigned.
	_ = plan.GasVersion
	return []Occupancy{{
		Kind: OccupancySuiObject, Network: strings.TrimSpace(plan.Network), Identity: obj,
	}}, nil
}
func (suiAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := sui.NormalizeAddress(a), sui.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// HexPubKey is a small helper for tests / hosts that store uncompressed keys as hex.
func HexPubKey(pub []byte) string {
	return hex.EncodeToString(pub)
}
