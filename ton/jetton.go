package ton

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/tlb"
	"github.com/xssnick/tonutils-go/ton/wallet"
	"github.com/xssnick/tonutils-go/tvm/cell"
)

// Jetton plan constants (aligned with signer ton_jetton_transfer_v1 / TEP-74).
const (
	JettonPlanSchemaName    = "ton_jetton_transfer_v1"
	JettonPlanSchemaVersion = 1
	OpcodeJettonTransfer    = uint32(0x0f8a7ea5)
	MinForwardTonAmountNano = uint64(1)
)

// JettonTransferPlan freezes a Wallet V5R1 external message carrying a TEP-74
// Jetton transfer to the sender's Jetton wallet.
type JettonTransferPlan struct {
	Schema               string `json:"schema"`
	SchemaVersion        int    `json:"schemaVersion"`
	NetworkGlobalID      int32  `json:"networkGlobalId"`
	FromAddress          string `json:"fromAddress"`
	JettonMaster         string `json:"jettonMaster"`
	JettonWallet         string `json:"jettonWallet"`
	ToAddress            string `json:"toAddress"`
	AmountAtomic         string `json:"amountAtomic"`
	ForwardTonAmountNano string `json:"forwardTonAmountNano"`
	AmountNanoTON        uint64 `json:"amountNanoTon"` // attached TON value for Jetton wallet
	Seqno                uint32 `json:"seqno"`
	ValidUntil           uint32 `json:"validUntil"`
	SendMode             uint8  `json:"sendMode"`
	IncludeStateInit     bool   `json:"includeStateInit"`
	SigningPubKeyHex     string `json:"signingPubKeyHex"`
}

// PreparedJetton is Prepare result for Jetton transfer.
type PreparedJetton struct {
	Inputs   []SigningInput
	From     string
	To       string
	Wallet   string
	Master   string
	Amount   string
	Seqno    uint32
	BodyHash []byte
}

// ValidateJettonPlan checks Jetton fields offline and binds from_address to pubkey.
func ValidateJettonPlan(plan JettonTransferPlan) error {
	if plan.Schema != JettonPlanSchemaName {
		return fmt.Errorf("ton jetton: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != JettonPlanSchemaVersion {
		return fmt.Errorf("ton jetton: unsupported schema_version %d", plan.SchemaVersion)
	}
	if err := validateNetworkGlobalID(plan.NetworkGlobalID); err != nil {
		return err
	}
	from := NormalizeAddress(plan.FromAddress)
	master := NormalizeAddress(plan.JettonMaster)
	walletAddr := NormalizeAddress(plan.JettonWallet)
	to := NormalizeAddress(plan.ToAddress)
	for name, addr := range map[string]string{
		"fromAddress": from, "jettonMaster": master, "jettonWallet": walletAddr, "toAddress": to,
	} {
		if addr == "" {
			return fmt.Errorf("ton jetton: invalid %s", name)
		}
	}
	if from != strings.TrimSpace(plan.FromAddress) || master != strings.TrimSpace(plan.JettonMaster) ||
		walletAddr != strings.TrimSpace(plan.JettonWallet) || to != strings.TrimSpace(plan.ToAddress) {
		return fmt.Errorf("ton jetton: addresses must be normalized raw")
	}
	if from == to || from == walletAddr {
		return fmt.Errorf("ton jetton: from must differ from to/jettonWallet")
	}
	if _, err := parsePositiveUint64("amountAtomic", plan.AmountAtomic); err != nil {
		return err
	}
	fwd, err := parsePositiveUint64("forwardTonAmountNano", plan.ForwardTonAmountNano)
	if err != nil {
		return err
	}
	if fwd < MinForwardTonAmountNano {
		return fmt.Errorf("ton jetton: forwardTonAmountNano must be >= %d", MinForwardTonAmountNano)
	}
	if plan.AmountNanoTON == 0 {
		return fmt.Errorf("ton jetton: amountNanoTon must be > 0")
	}
	if plan.ValidUntil == 0 {
		return fmt.Errorf("ton jetton: validUntil must be > 0")
	}
	if plan.SendMode == 0 {
		return fmt.Errorf("ton jetton: sendMode must be non-zero")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	derived, err := AddressFromPubKey(pub, plan.NetworkGlobalID)
	if err != nil {
		return err
	}
	if derived != from {
		return fmt.Errorf("ton jetton: signing_pub_key does not match from_address")
	}
	return nil
}

func parsePositiveUint64(name, s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("ton jetton: %s required", name)
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("ton jetton: %s must be positive uint64", name)
	}
	return n, nil
}

func buildJettonTransfer(plan JettonTransferPlan) (*builtTransfer, error) {
	if err := ValidateJettonPlan(plan); err != nil {
		return nil, err
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	jettonWallet, err := address.ParseRawAddr(strings.TrimSpace(plan.JettonWallet))
	if err != nil {
		return nil, fmt.Errorf("ton jetton: jettonWallet parse: %w", err)
	}
	toAddr, err := address.ParseRawAddr(strings.TrimSpace(plan.ToAddress))
	if err != nil {
		return nil, fmt.Errorf("ton jetton: to parse: %w", err)
	}
	fromAddr, err := address.ParseRawAddr(strings.TrimSpace(plan.FromAddress))
	if err != nil {
		return nil, fmt.Errorf("ton jetton: from parse: %w", err)
	}
	amountAtomic, _ := parsePositiveUint64("amountAtomic", plan.AmountAtomic)
	forwardNano, _ := parsePositiveUint64("forwardTonAmountNano", plan.ForwardTonAmountNano)

	body := cell.BeginCell().
		MustStoreUInt(uint64(OpcodeJettonTransfer), 32).
		MustStoreUInt(0, 64).
		MustStoreBigCoins(new(big.Int).SetUint64(amountAtomic)).
		MustStoreAddr(toAddr).
		MustStoreAddr(fromAddr).
		MustStoreBoolBit(false).
		MustStoreBigCoins(new(big.Int).SetUint64(forwardNano)).
		MustStoreBoolBit(false).
		EndCell()

	msg := &wallet.Message{
		Mode: plan.SendMode,
		InternalMessage: &tlb.InternalMessage{
			IHRDisabled: true,
			Bounce:      true,
			DstAddr:     jettonWallet,
			Amount:      tlb.FromNanoTON(new(big.Int).SetUint64(plan.AmountNanoTON)),
			Body:        body,
		},
	}
	actions, err := wallet.PackV5OutActions([]*wallet.Message{msg})
	if err != nil {
		return nil, fmt.Errorf("ton jetton: pack actions: %w", err)
	}

	walletID := wallet.V5R1ID{
		NetworkGlobalID: plan.NetworkGlobalID,
		WorkChain:       WorkchainBase,
		SubwalletNumber: uint16(SubwalletNumber),
		WalletVersion:   0,
	}.Serialized()

	payload := cell.BeginCell().
		MustStoreUInt(0x7369676e, 32).
		MustStoreUInt(uint64(walletID), 32).
		MustStoreUInt(uint64(plan.ValidUntil), 32).
		MustStoreUInt(uint64(plan.Seqno), 32).
		MustStoreBuilder(actions)
	toSign := payload.EndCell()

	var stateInit *tlb.StateInit
	if plan.IncludeStateInit {
		cfg := wallet.ConfigV5R1Final{NetworkGlobalID: plan.NetworkGlobalID, Workchain: WorkchainBase}
		stateInit, err = wallet.GetStateInit(ed25519.PublicKey(pub), cfg, SubwalletNumber)
		if err != nil {
			return nil, fmt.Errorf("ton jetton: state init: %w", err)
		}
	}

	return &builtTransfer{
		payloadBuilder: payload,
		toSign:         toSign,
		bodyHash:       toSign.Hash(),
		fromAddr:       fromAddr,
		toAddr:         toAddr,
		pub:            ed25519.PublicKey(pub),
		stateInit:      stateInit,
	}, nil
}

// PrepareJetton returns the V5R1 cell hash for Jetton transfer.
func PrepareJetton(plan JettonTransferPlan) (PreparedJetton, error) {
	built, err := buildJettonTransfer(plan)
	if err != nil {
		return PreparedJetton{}, err
	}
	hash := append([]byte(nil), built.bodyHash...)
	from := NormalizeAddress(plan.FromAddress)
	to := NormalizeAddress(plan.ToAddress)
	return PreparedJetton{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        hash,
			ExpectedSender: from,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadDigest,
		}},
		From:     from,
		To:       to,
		Wallet:   NormalizeAddress(plan.JettonWallet),
		Master:   NormalizeAddress(plan.JettonMaster),
		Amount:   strings.TrimSpace(plan.AmountAtomic),
		Seqno:    plan.Seqno,
		BodyHash: hash,
	}, nil
}

// AssembleJetton attaches signature and returns external-message BOC.
func AssembleJetton(plan JettonTransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareJetton(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("ton jetton: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("ton jetton: signature inputID mismatch")
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("ton jetton: signature len %d", len(sig))
	}
	built, err := buildJettonTransfer(plan)
	if err != nil {
		return nil, err
	}
	return assembleBOC(built, sig)
}

// VerifySignedJetton checks BOC against frozen Jetton plan.
func VerifySignedJetton(boc []byte, plan JettonTransferPlan) error {
	if len(boc) == 0 {
		return errors.New("ton jetton: empty boc")
	}
	prepared, err := PrepareJetton(plan)
	if err != nil {
		return err
	}
	sig, err := extractSignatureFromBOC(boc)
	if err != nil {
		return err
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return errors.New("ton jetton: signature rejected")
	}
	again, err := AssembleJetton(plan, []Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		return fmt.Errorf("ton jetton: re-assemble: %w", err)
	}
	if !bytes.Equal(again, boc) {
		return errors.New("ton jetton: boc diverges from Assemble")
	}
	return nil
}
