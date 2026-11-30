package chainplan

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/algorand"
	"github.com/moatsign/moatsign-mpc-sdk/aptos"
	"github.com/moatsign/moatsign-mpc-sdk/movement"
	"github.com/moatsign/moatsign-mpc-sdk/near"
	"github.com/moatsign/moatsign-mpc-sdk/solana"
	"github.com/moatsign/moatsign-mpc-sdk/stellar"
	"github.com/moatsign/moatsign-mpc-sdk/sui"
	"github.com/moatsign/moatsign-mpc-sdk/ton"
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

type tonAdapter struct{}

func (tonAdapter) Name() string       { return "ton" }
func (tonAdapter) Profiles() []string { return []string{"ton"} }
func (tonAdapter) Algorithm() string  { return AlgorithmFrost }
func (tonAdapter) Scheme() string     { return SchemeEd25519 }
func (tonAdapter) Recognize(body []byte) bool {
	if len(body) == 0 || body[0] != '{' {
		return false
	}
	var probe map[string]any
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	if schema, _ := probe["schema"].(string); schema == ton.JettonPlanSchemaName {
		var plan ton.JettonTransferPlan
		return json.Unmarshal(body, &plan) == nil && plan.FromAddress != "" && plan.JettonWallet != "" && plan.SigningPubKeyHex != ""
	}
	var plan ton.TransferPlan
	if json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.FromAddress != "" && plan.ToAddress != "" && plan.AmountNanoTON > 0 && plan.SigningPubKeyHex != ""
}
func (tonAdapter) Prepare(body []byte) ([]Input, error) {
	if tonIsJetton(body) {
		var plan ton.JettonTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		prepared, err := ton.PrepareJetton(plan)
		if err != nil {
			return nil, err
		}
		out := make([]Input, len(prepared.Inputs))
		for i, in := range prepared.Inputs {
			out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
		}
		return out, nil
	}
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
	ts := make([]ton.Signature, len(sigs))
	for i, s := range sigs {
		ts[i] = ton.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	if tonIsJetton(body) {
		var plan ton.JettonTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		return ton.AssembleJetton(plan, ts)
	}
	var plan ton.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	return ton.Assemble(plan, ts)
}
func (tonAdapter) VerifySigned(raw, body []byte) error {
	if tonIsJetton(body) {
		var plan ton.JettonTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return err
		}
		return ton.VerifySignedJetton(raw, plan)
	}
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
	if tonIsJetton(body) {
		var plan ton.JettonTransferPlan
		if err := json.Unmarshal(body, &plan); err != nil {
			return nil, err
		}
		from := ton.NormalizeAddress(plan.FromAddress)
		wallet := ton.NormalizeAddress(plan.JettonWallet)
		if from == "" || wallet == "" {
			return nil, fmt.Errorf("ton: missing from/jettonWallet for occupancy")
		}
		// Not looser than shared_memo native: bind account + jetton wallet + seqno.
		id := from + "#jetton:" + wallet + "#seqno:" + strconv.FormatUint(uint64(plan.Seqno), 10)
		return []Occupancy{{Kind: OccupancyTONAccount, Network: "", Identity: id}}, nil
	}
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
	memo := strings.TrimSpace(plan.Comment)
	if memo == "" {
		return nil, fmt.Errorf("ton: memo/comment required for occupancy (shared_memo)")
	}
	id := from + "#memo:" + memo
	return []Occupancy{{Kind: OccupancyTONAccount, Network: "", Identity: id}}, nil
}

func tonIsJetton(body []byte) bool {
	var probe map[string]any
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	schema, _ := probe["schema"].(string)
	return schema == ton.JettonPlanSchemaName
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

type aptosAdapter struct{}

func (aptosAdapter) Name() string       { return "aptos" }
func (aptosAdapter) Profiles() []string { return []string{"aptos"} }
func (aptosAdapter) Algorithm() string  { return AlgorithmFrost }
func (aptosAdapter) Scheme() string     { return SchemeEd25519 }
func (aptosAdapter) Recognize(body []byte) bool {
	var plan aptos.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return strings.HasPrefix(net, "aptos-") && plan.FromAddress != "" && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (aptosAdapter) Prepare(body []byte) ([]Input, error) {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := aptos.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (aptosAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]aptos.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = aptos.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return aptos.Assemble(plan, ss)
}
func (aptosAdapter) VerifySigned(raw, body []byte) error {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return aptos.VerifySigned(raw, plan)
}
func (aptosAdapter) Address(pub []byte, _ string) (string, error) {
	return aptos.AddressFromPubKey(pub)
}
func (aptosAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchAptosFamilyNetwork("aptos", hostNetwork, plan.Network)
}
func (aptosAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan aptos.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := aptos.NormalizeAddress(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("aptos: missing from for occupancy")
	}
	id := from + "#sequence:" + strings.TrimSpace(plan.SequenceNumber)
	return []Occupancy{{Kind: OccupancyAptosAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (aptosAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := aptos.NormalizeAddress(a), aptos.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

type movementAdapter struct{}

func (movementAdapter) Name() string       { return "movement" }
func (movementAdapter) Profiles() []string { return []string{"movement"} }
func (movementAdapter) Algorithm() string  { return AlgorithmFrost }
func (movementAdapter) Scheme() string     { return SchemeEd25519 }
func (movementAdapter) Recognize(body []byte) bool {
	var plan movement.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return strings.HasPrefix(net, "movement-") && plan.FromAddress != "" && plan.ToAddress != "" && plan.Amount != "" && plan.SigningPubKeyHex != ""
}
func (movementAdapter) Prepare(body []byte) ([]Input, error) {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := movement.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (movementAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]movement.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = movement.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return movement.Assemble(plan, ss)
}
func (movementAdapter) VerifySigned(raw, body []byte) error {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return movement.VerifySigned(raw, plan)
}
func (movementAdapter) Address(pub []byte, _ string) (string, error) {
	return movement.AddressFromPubKey(pub)
}
func (movementAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchAptosFamilyNetwork("movement", hostNetwork, plan.Network)
}
func (movementAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan movement.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	from := movement.NormalizeAddress(plan.FromAddress)
	if from == "" {
		return nil, fmt.Errorf("movement: missing from for occupancy")
	}
	id := from + "#sequence:" + strings.TrimSpace(plan.SequenceNumber)
	return []Occupancy{{Kind: OccupancyMovementAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (movementAdapter) AddressesEqual(a, b, _ string) bool {
	na, nb := movement.NormalizeAddress(a), movement.NormalizeAddress(b)
	if na != "" && nb != "" {
		return na == nb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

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

func matchAptosFamilyNetwork(family, hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" || planNetwork == "" {
		return nil
	}
	if !strings.HasPrefix(planNetwork, family+"-") {
		return fmt.Errorf("%s: plan network %q is not a %s-* label", family, planNetwork, family)
	}
	if strings.HasPrefix(hostNetwork, "aptos-") && family == "movement" {
		return fmt.Errorf("movement: aptos host network %q rejected", hostNetwork)
	}
	if strings.HasPrefix(hostNetwork, "movement-") && family == "aptos" {
		return fmt.Errorf("aptos: movement host network %q rejected", hostNetwork)
	}
	if hostNetwork == planNetwork {
		return nil
	}
	if strings.Contains(hostNetwork, planNetwork) || strings.Contains(planNetwork, hostNetwork) {
		return nil
	}
	// Allow host "aptos-local" / "local" aliases within the same family prefix.
	aliases := map[string]string{
		"aptos": "aptos-mainnet", "aptos_mainnet": "aptos-mainnet", "aptos-mainnet": "aptos-mainnet",
		"aptos_testnet": "aptos-testnet", "aptos-testnet": "aptos-testnet",
		"aptos_local": "aptos-local", "aptos-local": "aptos-local", "local": "aptos-local",
		"movement": "movement-mainnet", "movement_mainnet": "movement-mainnet", "movement-mainnet": "movement-mainnet",
		"movement_testnet": "movement-testnet", "movement-testnet": "movement-testnet",
		"movement_local": "movement-local", "movement-local": "movement-local",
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
	return fmt.Errorf("%s: network mismatch plan %q host %q", family, planNetwork, hostNetwork)
}

// HexPubKey is a small helper for tests / hosts that store uncompressed keys as hex.
func HexPubKey(pub []byte) string {
	return hex.EncodeToString(pub)
}

type stellarAdapter struct{}

func (stellarAdapter) Name() string       { return "stellar" }
func (stellarAdapter) Profiles() []string { return []string{"stellar"} }
func (stellarAdapter) Algorithm() string  { return AlgorithmFrost }
func (stellarAdapter) Scheme() string     { return SchemeEd25519 }
func (stellarAdapter) Recognize(body []byte) bool {
	var plan stellar.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return strings.HasPrefix(net, "stellar-") && plan.SourceAccount != "" && plan.Destination != "" &&
		plan.AmountStroops != "" && plan.MemoType == stellar.MemoTypeID && plan.MemoID != "" && plan.SigningPubKeyHex != ""
}
func (stellarAdapter) Prepare(body []byte) ([]Input, error) {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := stellar.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (stellarAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]stellar.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = stellar.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return stellar.Assemble(plan, ss)
}
func (stellarAdapter) VerifySigned(raw, body []byte) error {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return stellar.VerifySigned(raw, plan)
}
func (stellarAdapter) Address(pub []byte, _ string) (string, error) {
	return stellar.AddressFromPubKey(pub)
}
func (stellarAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchStellarNetwork(hostNetwork, plan.Network)
}
func (stellarAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan stellar.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	src := stellar.NormalizeAddress(plan.SourceAccount)
	if src == "" {
		return nil, fmt.Errorf("stellar: missing source for occupancy")
	}
	memoID, err := stellar.NormalizeMemoID(plan.MemoID)
	if err != nil {
		return nil, fmt.Errorf("stellar: memoId required for occupancy (shared_memo): %w", err)
	}
	id := src + "#memo_id:" + memoID
	return []Occupancy{{Kind: OccupancyStellarAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (stellarAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

type algorandAdapter struct{}

func (algorandAdapter) Name() string       { return "algorand" }
func (algorandAdapter) Profiles() []string { return []string{"algorand"} }
func (algorandAdapter) Algorithm() string  { return AlgorithmFrost }
func (algorandAdapter) Scheme() string     { return SchemeEd25519 }
func (algorandAdapter) Recognize(body []byte) bool {
	var plan algorand.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	return (net == algorand.NetworkTestnet || net == algorand.NetworkLocal) && plan.Sender != "" &&
		plan.Receiver != "" && plan.AmountMicro != "" && strings.TrimSpace(plan.Note) != "" && plan.SigningPubKeyHex != ""
}
func (algorandAdapter) Prepare(body []byte) ([]Input, error) {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := algorand.Prepare(plan)
	if err != nil {
		return nil, err
	}
	out := make([]Input, len(prepared.Inputs))
	for i, in := range prepared.Inputs {
		out[i] = Input{InputID: in.InputID, Payload: in.Payload, ExpectedSender: in.ExpectedSender, Scheme: in.Scheme, PayloadKind: in.PayloadKind}
	}
	return out, nil
}
func (algorandAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	ss := make([]algorand.Signature, len(sigs))
	for i, s := range sigs {
		ss[i] = algorand.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return algorand.Assemble(plan, ss)
}
func (algorandAdapter) VerifySigned(raw, body []byte) error {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return algorand.VerifySigned(raw, plan)
}
func (algorandAdapter) Address(pub []byte, _ string) (string, error) {
	return algorand.AddressFromPubKey(pub)
}
func (algorandAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchAlgorandNetwork(hostNetwork, plan.Network)
}
func (algorandAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan algorand.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	snd := algorand.NormalizeAddress(plan.Sender)
	if snd == "" {
		return nil, fmt.Errorf("algorand: missing sender for occupancy")
	}
	note, err := algorand.NormalizeNote(plan.Note)
	if err != nil {
		return nil, fmt.Errorf("algorand: note required for occupancy (shared_memo): %w", err)
	}
	id := snd + "#note:" + note
	return []Occupancy{{Kind: OccupancyAlgorandAccount, Network: strings.TrimSpace(plan.Network), Identity: id}}, nil
}
func (algorandAdapter) AddressesEqual(a, b, _ string) bool {
	return algorand.NormalizeAddress(a) == algorand.NormalizeAddress(b)
}

func matchStellarNetwork(hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" || planNetwork == "" {
		return nil
	}
	if !strings.HasPrefix(planNetwork, "stellar-") {
		return fmt.Errorf("stellar: plan network %q is not a stellar-* label", planNetwork)
	}
	if hostNetwork == planNetwork {
		return nil
	}
	aliases := map[string]string{
		"stellar": "stellar-mainnet", "stellar_mainnet": "stellar-mainnet",
		"stellar_testnet": "stellar-testnet", "testnet": "stellar-testnet",
		"stellar_local": "stellar-testnet", "local": "stellar-testnet",
	}
	hn, pn := aliases[hostNetwork], aliases[planNetwork]
	if hn == "" {
		hn = hostNetwork
	}
	if pn == "" {
		pn = planNetwork
	}
	if hn == pn {
		return nil
	}
	return fmt.Errorf("stellar: network mismatch plan %q host %q", planNetwork, hostNetwork)
}

func matchAlgorandNetwork(hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" || planNetwork == "" {
		return nil
	}
	if !strings.HasPrefix(planNetwork, "algorand-") {
		return fmt.Errorf("algorand: plan network %q is not an algorand-* label", planNetwork)
	}
	if hostNetwork == planNetwork {
		return nil
	}
	aliases := map[string]string{
		"algorand": "algorand-testnet", "algorand_testnet": "algorand-testnet",
		"algorand_local": "algorand-local", "local": "algorand-local",
	}
	hn, pn := aliases[hostNetwork], aliases[planNetwork]
	if hn == "" {
		hn = hostNetwork
	}
	if pn == "" {
		pn = planNetwork
	}
	if hn == pn {
		return nil
	}
	// local and testnet share genesis in lab.
	if (hn == algorand.NetworkLocal || hn == algorand.NetworkTestnet) &&
		(pn == algorand.NetworkLocal || pn == algorand.NetworkTestnet) {
		return nil
	}
	return fmt.Errorf("algorand: network mismatch plan %q host %q", planNetwork, hostNetwork)
}

func matchSolanaNetwork(hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" || planNetwork == "" {
		return nil
	}
	if hostNetwork == planNetwork {
		return nil
	}
	if strings.Contains(hostNetwork, planNetwork) || strings.Contains(planNetwork, hostNetwork) {
		return nil
	}
	aliases := map[string]string{
		"solana": "mainnet", "solana_mainnet": "mainnet", "mainnet-beta": "mainnet",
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
