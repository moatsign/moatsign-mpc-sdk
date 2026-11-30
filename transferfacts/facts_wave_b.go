package transferfacts

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

const (
	// Additional families (Aptos/Sui/Stellar/UTXO/TON/NEAR)
	FamilyAptos   = "aptos"
	FamilySui     = "sui"
	FamilyStellar = "stellar"
	FamilyBTC     = "btc"
	FamilyLTC     = "ltc"
	FamilyTON     = "ton"
	FamilyNEAR    = "near"

	// Operations
	OpAptosCoinTransfer = "aptos_coin_transfer"
	OpSuiTransfer       = "sui_transfer"
	OpStellarPayment    = "stellar_payment"
	OpUTXOTransfer      = "utxo_transfer"
	OpJettonTransfer    = "jetton_transfer"
	OpNEP141FTTransfer  = "nep141_ft_transfer"
	// NEAR-storage-deposit-v1 (NEP-145); amount_atomic = attached_deposit yocto.
	OpNearStorageDeposit = "near_storage_deposit"

	// Align 02 ParseUTXO max inputs.
	maxUTXOInputs = 500
)

// parseAptos extracts facts for aptos_account::transfer (operation=aptos_coin_transfer).
func parseAptos(plan []byte) (TransferFacts, error) {
	var p struct {
		Network      string `json:"network"`
		ChainID      string `json:"chainId"`
		FromAddress  string `json:"fromAddress"`
		ToAddress    string `json:"toAddress"`
		Amount       string `json:"amount"`
		MaxGasAmount string `json:"maxGasAmount"`
		GasUnitPrice string `json:"gasUnitPrice"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: aptos decode: %v", ErrInvalidPlan, err)
	}
	from := strings.TrimSpace(p.FromAddress)
	to := strings.TrimSpace(p.ToAddress)
	amt := strings.TrimSpace(p.Amount)
	if from == "" || to == "" || amt == "" {
		return TransferFacts{}, fmt.Errorf("%w: aptos missing from/to/amount", ErrInvalidPlan)
	}
	if err := requirePositiveDecimal(amt, "amount"); err != nil {
		return TransferFacts{}, err
	}
	fee := aptosFeeLimit(p.MaxGasAmount, p.GasUnitPrice)
	return TransferFacts{
		Family: FamilyAptos, Operation: OpAptosCoinTransfer,
		Network: strings.TrimSpace(p.Network), ChainID: strings.TrimSpace(p.ChainID),
		From: from, To: to, AmountAtomic: amt, FeeLimitAtomic: fee,
		ParseSource: "transferfacts.aptos_coin_transfer",
	}, nil
}

func aptosFeeLimit(maxGas, unitPrice string) string {
	mg := strings.TrimSpace(maxGas)
	up := strings.TrimSpace(unitPrice)
	if mg == "" {
		return ""
	}
	a := new(big.Int)
	if _, ok := a.SetString(mg, 10); !ok || a.Sign() < 0 {
		return mg
	}
	if up == "" {
		return a.String()
	}
	b := new(big.Int)
	if _, ok := b.SetString(up, 10); !ok || b.Sign() < 0 {
		return a.String()
	}
	return new(big.Int).Mul(a, b).String()
}

// parseSui extracts facts for Sui native coin transfer (operation=sui_transfer).
func parseSui(plan []byte) (TransferFacts, error) {
	var p struct {
		Network   string `json:"network"`
		Sender    string `json:"sender"`
		Recipient string `json:"recipient"`
		Amount    string `json:"amount"`
		GasBudget string `json:"gasBudget"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: sui decode: %v", ErrInvalidPlan, err)
	}
	from := strings.TrimSpace(p.Sender)
	to := strings.TrimSpace(p.Recipient)
	amt := strings.TrimSpace(p.Amount)
	if from == "" || to == "" || amt == "" {
		return TransferFacts{}, fmt.Errorf("%w: sui missing sender/recipient/amount", ErrInvalidPlan)
	}
	if err := requirePositiveDecimal(amt, "amount"); err != nil {
		return TransferFacts{}, err
	}
	return TransferFacts{
		Family: FamilySui, Operation: OpSuiTransfer, Network: strings.TrimSpace(p.Network),
		From: from, To: to, AmountAtomic: amt, FeeLimitAtomic: strings.TrimSpace(p.GasBudget),
		ParseSource: "transferfacts.sui_transfer",
	}, nil
}

// parseStellar extracts Stellar Payment facts (shared_memo / MemoID).
// Valid memoType=id + non-empty memoId → HasMemoOrTag=true; empty/illegal → ErrInvalidPlan.
func parseStellar(plan []byte) (TransferFacts, error) {
	var p struct {
		Network       string `json:"network"`
		SourceAccount string `json:"sourceAccount"`
		Destination   string `json:"destination"`
		AmountStroops string `json:"amountStroops"`
		FeeStroops    string `json:"feeStroops"`
		MemoType      string `json:"memoType"`
		MemoID        string `json:"memoId"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: stellar decode: %v", ErrInvalidPlan, err)
	}
	from := strings.TrimSpace(p.SourceAccount)
	to := strings.TrimSpace(p.Destination)
	amt := strings.TrimSpace(p.AmountStroops)
	if from == "" || to == "" || amt == "" {
		return TransferFacts{}, fmt.Errorf("%w: stellar missing source/destination/amount", ErrInvalidPlan)
	}
	if err := requirePositiveDecimal(amt, "amountStroops"); err != nil {
		return TransferFacts{}, err
	}
	mt := strings.ToLower(strings.TrimSpace(p.MemoType))
	memo := strings.TrimSpace(p.MemoID)
	if mt != "id" || memo == "" {
		return TransferFacts{}, fmt.Errorf("%w: stellar requires memoType=id and non-empty memoId", ErrInvalidPlan)
	}
	if _, err := strconv.ParseUint(memo, 10, 64); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: stellar memoId must be unsigned decimal", ErrInvalidPlan)
	}
	return TransferFacts{
		Family: FamilyStellar, Operation: OpStellarPayment, Network: strings.TrimSpace(p.Network),
		From: from, To: to, AmountAtomic: amt, FeeLimitAtomic: strings.TrimSpace(p.FeeStroops),
		MemoOrTag: memo, HasMemoOrTag: true,
		ParseSource: "transferfacts.stellar_payment",
	}, nil
}

// parseUTXO extracts minimal UTXO facts for btc / ltc (operation=utxo_transfer).
// from = first input sourceAddress (all inputs must share the same source when set);
// to = recipientAddress; amount = targetSats; fee = feeSats.
func parseUTXO(plan []byte, family string) (TransferFacts, error) {
	var p struct {
		Network          string `json:"network"`
		Inputs           []struct {
			SourceAddress string `json:"sourceAddress"`
			ValueSats     int64  `json:"valueSats"`
		} `json:"inputs"`
		RecipientAddress string `json:"recipientAddress"`
		TargetSats       int64  `json:"targetSats"`
		FeeSats          int64  `json:"feeSats"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: utxo decode: %v", ErrInvalidPlan, err)
	}
	if len(p.Inputs) == 0 {
		return TransferFacts{}, fmt.Errorf("%w: utxo missing inputs", ErrInvalidPlan)
	}
	if len(p.Inputs) > maxUTXOInputs {
		return TransferFacts{}, fmt.Errorf("%w: utxo inputs exceed max %d", ErrInvalidPlan, maxUTXOInputs)
	}
	to := strings.TrimSpace(p.RecipientAddress)
	if to == "" || p.TargetSats <= 0 {
		return TransferFacts{}, fmt.Errorf("%w: utxo missing recipient or non-positive targetSats", ErrInvalidPlan)
	}
	from := strings.TrimSpace(p.Inputs[0].SourceAddress)
	for i, in := range p.Inputs {
		src := strings.TrimSpace(in.SourceAddress)
		if src == "" {
			return TransferFacts{}, fmt.Errorf("%w: utxo input[%d] missing sourceAddress", ErrInvalidPlan, i)
		}
		if from == "" {
			from = src
		} else if src != from {
			// Multi-source HD spends: expose first source only (STATUS); do not invent aggregate.
			// Keep from as first; still valid.
			_ = src
		}
	}
	if family == "" {
		family = detectUTXOFamily(from, to, strings.TrimSpace(p.Network))
	}
	if family != FamilyBTC && family != FamilyLTC {
		return TransferFacts{}, fmt.Errorf("%w: utxo family %q not in Wave B closed set (btc|ltc)", ErrInvalidPlan, family)
	}
	fee := ""
	if p.FeeSats > 0 {
		fee = strconv.FormatInt(p.FeeSats, 10)
	}
	return TransferFacts{
		Family: family, Operation: OpUTXOTransfer, Network: strings.TrimSpace(p.Network),
		From: from, To: to, AmountAtomic: strconv.FormatInt(p.TargetSats, 10),
		FeeLimitAtomic: fee, ParseSource: "transferfacts.utxo_" + family,
	}, nil
}

func detectUTXOFamily(from, to, network string) string {
	addr := strings.ToLower(from)
	if addr == "" {
		addr = strings.ToLower(to)
	}
	switch {
	case strings.HasPrefix(addr, "ltc1"), strings.HasPrefix(addr, "tltc1"), strings.HasPrefix(addr, "rltc1"):
		return FamilyLTC
	case strings.HasPrefix(addr, "bc1"), strings.HasPrefix(addr, "tb1"), strings.HasPrefix(addr, "bcrt1"):
		return FamilyBTC
	}
	// Fallback: network alone cannot distinguish mainnet BTC vs LTC; leave empty → ErrInvalidPlan.
	_ = network
	return ""
}

// parseJetton extracts TON Jetton facts (schema=ton_jetton_transfer_v1).
// Token field = jettonMaster (STATUS); jettonWallet is the sender wallet, not Token.
func parseJetton(plan []byte) (TransferFacts, error) {
	var p struct {
		Schema       string `json:"schema"`
		FromAddress  string `json:"fromAddress"`
		ToAddress    string `json:"toAddress"`
		JettonMaster string `json:"jettonMaster"`
		JettonWallet string `json:"jettonWallet"`
		AmountAtomic string `json:"amountAtomic"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: jetton decode: %v", ErrInvalidPlan, err)
	}
	if strings.TrimSpace(p.Schema) != "ton_jetton_transfer_v1" {
		return TransferFacts{}, fmt.Errorf("%w: jetton schema", ErrInvalidPlan)
	}
	from := strings.TrimSpace(p.FromAddress)
	to := strings.TrimSpace(p.ToAddress)
	master := strings.TrimSpace(p.JettonMaster)
	amt := strings.TrimSpace(p.AmountAtomic)
	if from == "" || to == "" || master == "" || amt == "" {
		return TransferFacts{}, fmt.Errorf("%w: jetton missing from/to/master/amount", ErrInvalidPlan)
	}
	if err := requirePositiveDecimal(amt, "amountAtomic"); err != nil {
		return TransferFacts{}, err
	}
	return TransferFacts{
		Family: FamilyTON, Operation: OpJettonTransfer,
		From: from, To: to, Token: master, AmountAtomic: amt,
		// Mint carries jetton wallet for audit (optional omitempty field reuse).
		Mint: strings.TrimSpace(p.JettonWallet),
		ParseSource: "transferfacts.jetton_transfer",
	}, nil
}

// parseNEP141 extracts NEAR ft_transfer facts (schema=near_ft_transfer_v1).
func parseNEP141(plan []byte) (TransferFacts, error) {
	var p struct {
		Network    string `json:"network"`
		Schema     string `json:"schema"`
		SignerID   string `json:"signer_id"`
		FTContract string `json:"ft_contract"`
		ReceiverID string `json:"receiver_id"`
		Amount     string `json:"amount"`
		Gas        string `json:"gas"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: nep141 decode: %v", ErrInvalidPlan, err)
	}
	if strings.TrimSpace(p.Schema) != "near_ft_transfer_v1" {
		return TransferFacts{}, fmt.Errorf("%w: nep141 schema", ErrInvalidPlan)
	}
	from := strings.TrimSpace(p.SignerID)
	to := strings.TrimSpace(p.ReceiverID)
	token := strings.TrimSpace(p.FTContract)
	amt := strings.TrimSpace(p.Amount)
	if from == "" || to == "" || token == "" || amt == "" {
		return TransferFacts{}, fmt.Errorf("%w: nep141 missing signer/receiver/ft_contract/amount", ErrInvalidPlan)
	}
	if err := requirePositiveDecimal(amt, "amount"); err != nil {
		return TransferFacts{}, err
	}
	return TransferFacts{
		Family: FamilyNEAR, Operation: OpNEP141FTTransfer, Network: strings.TrimSpace(p.Network),
		From: from, To: to, Token: token, AmountAtomic: amt,
		FeeLimitAtomic: strings.TrimSpace(p.Gas),
		ParseSource: "transferfacts.nep141_ft_transfer",
	}, nil
}

// parseNearStorageDeposit extracts NEP-145 storage_deposit facts.
// amount_atomic = attached_deposit (yocto); to = account_id or signer when empty;
// token = ft_contract. Rejects near_ft_transfer_v1 / missing deposit as ErrInvalidPlan.
func parseNearStorageDeposit(plan []byte) (TransferFacts, error) {
	var p struct {
		Network         string `json:"network"`
		Schema          string `json:"schema"`
		PlanKind        string `json:"planKind"`
		SignerID        string `json:"signer_id"`
		FTContract      string `json:"ft_contract"`
		AccountID       string `json:"account_id"`
		AttachedDeposit string `json:"attached_deposit"`
		Gas             string `json:"gas"`
		Amount          string `json:"amount"` // ft_transfer field — must not substitute
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: near_storage_deposit decode: %v", ErrInvalidPlan, err)
	}
	schema := strings.TrimSpace(p.Schema)
	kind := strings.TrimSpace(p.PlanKind)
	if schema == "near_ft_transfer_v1" || schema == "near_transfer_v1" {
		return TransferFacts{}, fmt.Errorf("%w: storage_deposit must not use schema %q", ErrInvalidPlan, schema)
	}
	if schema != "" && schema != "near_storage_deposit_v1" {
		return TransferFacts{}, fmt.Errorf("%w: near_storage_deposit schema %q", ErrInvalidPlan, schema)
	}
	if kind != "" && kind != "storage_deposit" {
		return TransferFacts{}, fmt.Errorf("%w: near_storage_deposit planKind %q", ErrInvalidPlan, kind)
	}
	if schema == "" && kind == "" {
		return TransferFacts{}, fmt.Errorf("%w: near_storage_deposit requires schema or planKind", ErrInvalidPlan)
	}
	from := strings.TrimSpace(p.SignerID)
	token := strings.TrimSpace(p.FTContract)
	dep := strings.TrimSpace(p.AttachedDeposit)
	if from == "" || token == "" || dep == "" {
		return TransferFacts{}, fmt.Errorf("%w: near_storage_deposit missing signer_id/ft_contract/attached_deposit", ErrInvalidPlan)
	}
	// Reject ft_transfer amount field even when deposit is set (anti soft-scan / anti mix-up).
	if strings.TrimSpace(p.Amount) != "" {
		return TransferFacts{}, fmt.Errorf("%w: near_storage_deposit must not include ft amount field", ErrInvalidPlan)
	}
	if err := requirePositiveDecimal(dep, "attached_deposit"); err != nil {
		return TransferFacts{}, err
	}
	to := strings.TrimSpace(p.AccountID)
	if to == "" {
		to = from
	}
	return TransferFacts{
		Family: FamilyNEAR, Operation: OpNearStorageDeposit, Network: strings.TrimSpace(p.Network),
		From: from, To: to, Token: token, AmountAtomic: dep,
		FeeLimitAtomic: strings.TrimSpace(p.Gas),
		ParseSource: "transferfacts.near_storage_deposit",
	}, nil
}

func requirePositiveDecimal(s, field string) error {
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() <= 0 {
		return fmt.Errorf("%w: %s must be positive decimal", ErrInvalidPlan, field)
	}
	return nil
}
