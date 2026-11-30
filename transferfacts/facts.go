// Package transferfacts extracts Accept-time TransferFacts from frozen MPC plans.
//
// Field semantics align with signer-basic internal/chain/transfer (operation /
// amount_atomic / token / memo-or-tag), but parsers consume 08 MPC JSON
// (camelCase planKind), not a byte-for-byte 02 schema mirror.
// Facts do not authorize signing, prove balances, or query chain state.
package transferfacts

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// Family labels for TransferFacts.Family.
const (
	FamilyEVM    = "evm"
	FamilySolana = "solana"
	FamilyTRON   = "tron"
	FamilyXRP    = "xrp"
)

// Operation labels (aligned with signer-basic transfer facts + MPC typing).
const (
	OpNativeTransfer  = "native_transfer"
	OpERC20Transfer   = "erc20_transfer"
	OpSPLTransfer     = "spl_transfer"
	OpSPLWithdrawal   = "spl_withdrawal"
	OpTRC20Transfer   = "trc20_transfer"
	// P4-FACTS-1 Wave A
	OpATACreate              = "ata_create"
	OpATAClose               = "ata_close"
	OpEnergyDelegation       = "energy_delegation"
	OpFreezeBalanceV2        = "freeze_balance_v2"
	OpUndelegateResource     = "undelegate_resource"
	OpUnfreezeBalanceV2      = "unfreeze_balance_v2"
	OpWithdrawExpireUnfreeze = "withdraw_expire_unfreeze"
)

// TransferFacts is the stable Accept-time fact surface for SigningPolicy.
type TransferFacts struct {
	Family         string `json:"family"`
	Operation      string `json:"operation"`
	Network        string `json:"network,omitempty"`
	ChainID        string `json:"chain_id,omitempty"`
	From           string `json:"from"`
	To             string `json:"to"`
	Token          string `json:"token,omitempty"`
	AmountAtomic   string `json:"amount_atomic"`
	FeeLimitAtomic string `json:"fee_limit_atomic,omitempty"`
	MemoOrTag      string `json:"memo_or_tag,omitempty"`
	HasMemoOrTag   bool   `json:"has_memo_or_tag"`
	// Solana SPL extras
	SourceATA      string `json:"source_ata,omitempty"`
	DestinationATA string `json:"destination_ata,omitempty"`
	Mint           string `json:"mint,omitempty"`
	Decimals       *uint8 `json:"decimals,omitempty"`
	// ParseSource documents which parser produced these facts.
	ParseSource string `json:"parse_source"`
}

// ErrUnsupportedPlan means the plan is outside the closed facts set
// (FACTS-0 + FACTS-1 Wave A/B + NEAR-storage-deposit-v1).
var ErrUnsupportedPlan = errors.New("transferfacts: unsupported plan for facts parser")

// ErrInvalidPlan means the plan matched a known family but failed validation.
var ErrInvalidPlan = errors.New("transferfacts: invalid plan")

// Parse extracts TransferFacts from a frozen MPC plan body.
// Detection order: planKind / schema → family-specific required fields.
func Parse(plan []byte) (TransferFacts, error) {
	if len(plan) == 0 || plan[0] != '{' {
		return TransferFacts{}, fmt.Errorf("%w: empty or non-object", ErrInvalidPlan)
	}
	var probe map[string]any
	if err := json.Unmarshal(plan, &probe); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: %v", ErrInvalidPlan, err)
	}
	kind, _ := probe["planKind"].(string)
	kind = strings.TrimSpace(kind)
	schema, _ := probe["schema"].(string)
	schema = strings.TrimSpace(schema)

	switch kind {
	case "erc20-transfer", "erc20_transfer":
		return parseEVM(plan, kind)
	case "native":
		return parseEVM(plan, kind)
	case "spl_transfer", "spl_withdrawal":
		return parseSolanaSPL(plan, kind)
	case "ata_create", "ata_close":
		return parseSolanaATA(plan, kind)
	case "trc20_transfer", "transfer":
		return parseTRON(plan, kind)
	case "energy_delegation", "freeze_balance_v2", "undelegate_resource", "unfreeze_balance_v2", "withdraw_expire_unfreeze":
		return parseTRONOps(plan, kind)
	case "storage_deposit":
		return parseNearStorageDeposit(plan)
	}

	switch schema {
	case "ton_jetton_transfer_v1":
		return parseJetton(plan)
	case "near_ft_transfer_v1":
		return parseNEP141(plan)
	case "near_storage_deposit_v1":
		return parseNearStorageDeposit(plan)
	}

	// Wave B structural detection (no planKind on these 08 plans).
	if _, ok := probe["amountStroops"]; ok {
		if _, ok := probe["sourceAccount"]; ok {
			return parseStellar(plan)
		}
	}
	if _, ok := probe["gasObjectId"]; ok {
		if _, ok := probe["sender"]; ok {
			return parseSui(plan)
		}
	}
	if net, _ := probe["network"].(string); strings.HasPrefix(strings.ToLower(strings.TrimSpace(net)), "aptos-") {
		if _, ok := probe["fromAddress"]; ok {
			return parseAptos(plan)
		}
	}
	if _, ok := probe["fromAddress"]; ok {
		if _, ok := probe["sequenceNumber"]; ok {
			if _, ok := probe["maxGasAmount"]; ok {
				return parseAptos(plan)
			}
		}
	}
	if _, ok := probe["inputs"]; ok {
		if _, ok := probe["targetSats"]; ok {
			return parseUTXO(plan, "")
		}
	}

	// Native EVM often omits planKind.
	if _, ok := probe["chainId"]; ok {
		if _, ok := probe["from"]; ok {
			return parseEVM(plan, kind)
		}
	}
	// Native TRON without planKind.
	if _, ok := probe["amountSun"]; ok {
		if _, ok := probe["ownerAddress"]; ok {
			return parseTRON(plan, kind)
		}
	}
	// Solana native SOL.
	if _, ok := probe["lamports"]; ok {
		return parseSolanaNative(plan)
	}
	// XRPL Payment (shared_memo).
	if _, ok := probe["amountDrops"]; ok {
		if _, ok := probe["destination"]; ok {
			return parseXRP(plan)
		}
	}
	return TransferFacts{}, ErrUnsupportedPlan
}

// AmountBig returns AmountAtomic as *big.Int.
func (f TransferFacts) AmountBig() (*big.Int, bool) {
	if strings.TrimSpace(f.AmountAtomic) == "" {
		return nil, false
	}
	n := new(big.Int)
	if _, ok := n.SetString(strings.TrimSpace(f.AmountAtomic), 10); !ok {
		return nil, false
	}
	return n, true
}

func parseEVM(plan []byte, kind string) (TransferFacts, error) {
	var p struct {
		ChainID   string `json:"chainId"`
		From      string `json:"from"`
		To        string `json:"to"`
		Value     string `json:"value"`
		PlanKind  string `json:"planKind"`
		Token     string `json:"token"`
		Recipient string `json:"recipient"`
		Network   string `json:"network"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: evm decode: %v", ErrInvalidPlan, err)
	}
	from := strings.TrimSpace(p.From)
	to := strings.TrimSpace(p.To)
	value := strings.TrimSpace(p.Value)
	if from == "" || to == "" || value == "" {
		return TransferFacts{}, fmt.Errorf("%w: evm missing from/to/value", ErrInvalidPlan)
	}
	if _, ok := new(big.Int).SetString(value, 10); !ok {
		// allow 0x hex
		if strings.HasPrefix(strings.ToLower(value), "0x") {
			n := new(big.Int)
			if _, ok := n.SetString(value[2:], 16); !ok || n.Sign() <= 0 {
				return TransferFacts{}, fmt.Errorf("%w: evm bad value", ErrInvalidPlan)
			}
			value = n.String()
		} else {
			return TransferFacts{}, fmt.Errorf("%w: evm bad value", ErrInvalidPlan)
		}
	} else {
		n, _ := new(big.Int).SetString(value, 10)
		if n.Sign() <= 0 {
			return TransferFacts{}, fmt.Errorf("%w: evm value must be positive", ErrInvalidPlan)
		}
	}
	pk := strings.TrimSpace(p.PlanKind)
	if pk == "" {
		pk = kind
	}
	op := OpNativeTransfer
	token := ""
	recipient := to
	if pk == "erc20-transfer" || pk == "erc20_transfer" {
		op = OpERC20Transfer
		token = strings.TrimSpace(p.Token)
		if token == "" {
			token = to
		}
		if r := strings.TrimSpace(p.Recipient); r != "" {
			recipient = r
		}
	}
	return TransferFacts{
		Family: FamilyEVM, Operation: op, Network: strings.TrimSpace(p.Network),
		ChainID: strings.TrimSpace(p.ChainID), From: from, To: recipient,
		Token: token, AmountAtomic: value, ParseSource: "transferfacts.evm",
	}, nil
}

func parseSolanaSPL(plan []byte, kind string) (TransferFacts, error) {
	var p struct {
		Network          string `json:"network"`
		PlanKind         string `json:"planKind"`
		FeePayerPubKey   string `json:"feePayerPubKey"`
		SourceATA        string `json:"sourceAta"`
		DestinationATA   string `json:"destinationAta"`
		DestinationOwner string `json:"destinationOwner"`
		Mint             string `json:"mint"`
		Amount           uint64 `json:"amount"`
		Decimals         uint8  `json:"decimals"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: solana decode: %v", ErrInvalidPlan, err)
	}
	fee := strings.TrimSpace(p.FeePayerPubKey)
	mint := strings.TrimSpace(p.Mint)
	owner := strings.TrimSpace(p.DestinationOwner)
	src := strings.TrimSpace(p.SourceATA)
	dst := strings.TrimSpace(p.DestinationATA)
	if fee == "" || mint == "" || owner == "" || src == "" || dst == "" || p.Amount == 0 {
		return TransferFacts{}, fmt.Errorf("%w: solana spl missing fields or zero amount", ErrInvalidPlan)
	}
	op := OpSPLTransfer
	var decimals *uint8
	if kind == "spl_withdrawal" || p.PlanKind == "spl_withdrawal" {
		op = OpSPLWithdrawal
		d := p.Decimals
		decimals = &d
	}
	return TransferFacts{
		Family: FamilySolana, Operation: op, Network: strings.TrimSpace(p.Network),
		From: fee, To: owner, Token: mint, Mint: mint,
		AmountAtomic: strconv.FormatUint(p.Amount, 10),
		SourceATA: src, DestinationATA: dst, Decimals: decimals,
		ParseSource: "transferfacts.solana_spl",
	}, nil
}

func parseSolanaNative(plan []byte) (TransferFacts, error) {
	var p struct {
		Network         string `json:"network"`
		FeePayerPubKey  string `json:"feePayerPubKey"`
		RecipientPubKey string `json:"recipientPubKey"`
		Lamports        uint64 `json:"lamports"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: solana native decode: %v", ErrInvalidPlan, err)
	}
	fee := strings.TrimSpace(p.FeePayerPubKey)
	recip := strings.TrimSpace(p.RecipientPubKey)
	if fee == "" || recip == "" || p.Lamports == 0 {
		return TransferFacts{}, fmt.Errorf("%w: solana native missing fields", ErrInvalidPlan)
	}
	return TransferFacts{
		Family: FamilySolana, Operation: OpNativeTransfer, Network: strings.TrimSpace(p.Network),
		From: fee, To: recip, AmountAtomic: strconv.FormatUint(p.Lamports, 10),
		ParseSource: "transferfacts.solana_native",
	}, nil
}

func parseTRON(plan []byte, kind string) (TransferFacts, error) {
	var p struct {
		Network         string `json:"network"`
		PlanKind        string `json:"planKind"`
		OwnerAddress    string `json:"ownerAddress"`
		ToAddress       string `json:"toAddress"`
		ContractAddress string `json:"contractAddress"`
		AmountSun       string `json:"amountSun"`
		FeeLimitSun     string `json:"feeLimitSun"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: tron decode: %v", ErrInvalidPlan, err)
	}
	owner := strings.TrimSpace(p.OwnerAddress)
	to := strings.TrimSpace(p.ToAddress)
	amt := strings.TrimSpace(p.AmountSun)
	if owner == "" || to == "" || amt == "" {
		return TransferFacts{}, fmt.Errorf("%w: tron missing owner/to/amount", ErrInvalidPlan)
	}
	n := new(big.Int)
	if _, ok := n.SetString(amt, 10); !ok || n.Sign() <= 0 {
		return TransferFacts{}, fmt.Errorf("%w: tron bad amountSun", ErrInvalidPlan)
	}
	pk := strings.TrimSpace(p.PlanKind)
	if pk == "" {
		pk = kind
	}
	op := OpNativeTransfer
	token := ""
	fee := strings.TrimSpace(p.FeeLimitSun)
	if pk == "trc20_transfer" {
		op = OpTRC20Transfer
		token = strings.TrimSpace(p.ContractAddress)
		if token == "" {
			return TransferFacts{}, fmt.Errorf("%w: trc20 missing contractAddress", ErrInvalidPlan)
		}
		if fee == "" || fee == "0" {
			return TransferFacts{}, fmt.Errorf("%w: trc20 feeLimitSun required", ErrInvalidPlan)
		}
	}
	return TransferFacts{
		Family: FamilyTRON, Operation: op, Network: strings.TrimSpace(p.Network),
		From: owner, To: to, Token: token, AmountAtomic: amt, FeeLimitAtomic: fee,
		ParseSource: "transferfacts.tron",
	}, nil
}

func parseXRP(plan []byte) (TransferFacts, error) {
	var p struct {
		Network        string  `json:"network"`
		Account        string  `json:"account"`
		Destination    string  `json:"destination"`
		AmountDrops    uint64  `json:"amountDrops"`
		FeeDrops       uint64  `json:"feeDrops"`
		DestinationTag *uint32 `json:"destinationTag"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: xrp decode: %v", ErrInvalidPlan, err)
	}
	acct := strings.TrimSpace(p.Account)
	dest := strings.TrimSpace(p.Destination)
	if acct == "" || dest == "" || p.AmountDrops == 0 {
		return TransferFacts{}, fmt.Errorf("%w: xrp missing account/destination/amount", ErrInvalidPlan)
	}
	f := TransferFacts{
		Family: FamilyXRP, Operation: OpNativeTransfer, Network: strings.TrimSpace(p.Network),
		From: acct, To: dest, AmountAtomic: strconv.FormatUint(p.AmountDrops, 10),
		FeeLimitAtomic: strconv.FormatUint(p.FeeDrops, 10),
		ParseSource: "transferfacts.xrp",
	}
	// Align with 02 XRPLFacts: zero DestinationTag keeps omitted-tag behavior.
	if p.DestinationTag != nil && *p.DestinationTag != 0 {
		f.HasMemoOrTag = true
		f.MemoOrTag = strconv.FormatUint(uint64(*p.DestinationTag), 10)
	}
	return f, nil
}
