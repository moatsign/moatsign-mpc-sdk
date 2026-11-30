package near

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// NEP-141 ft_transfer plan (aligned with signer near_ft_transfer_v1).
const (
	FTPlanSchemaName       = "near_ft_transfer_v1"
	FTPlanSchemaVersion    = 1
	PlanSchemeFTTransfer   = "near_ft_transfer"
	DefaultFTTransferGas   = "30000000000000"
	FTAttachedDepositYocto = "1"
	ActionTagFunctionCall  = byte(2)
)

// FTTransferPlan freezes a NEP-141 ft_transfer FunctionCall.
// Transaction receiver is FTContract; token recipient is ReceiverID in args.
type FTTransferPlan struct {
	Network            string `json:"network"`
	Schema             string `json:"schema"`
	SchemaVersion      int    `json:"schema_version"`
	SignerID           string `json:"signer_id"`
	FTContract         string `json:"ft_contract"`
	ReceiverID         string `json:"receiver_id"`
	PublicKey          string `json:"public_key"`
	Nonce              string `json:"nonce"`
	BlockHash          string `json:"block_hash"`
	Amount             string `json:"amount"`
	Gas                string `json:"gas"`
	AttachedDeposit    string `json:"attached_deposit"`
	ReplacesPlanDigest string `json:"replaces_plan_digest,omitempty"`
}

type ftTransferArgs struct {
	ReceiverID string  `json:"receiver_id"`
	Amount     string  `json:"amount"`
	Memo       *string `json:"memo"`
}

// ValidateFTPlan checks frozen FT fields offline.
func ValidateFTPlan(plan FTTransferPlan) error {
	net := strings.TrimSpace(plan.Network)
	switch net {
	case NetworkMainnet, NetworkTestnet, NetworkLocal:
	default:
		return fmt.Errorf("near ft: network must be %s, %s or %s", NetworkMainnet, NetworkTestnet, NetworkLocal)
	}
	if plan.Schema != FTPlanSchemaName {
		return fmt.Errorf("near ft: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != FTPlanSchemaVersion {
		return fmt.Errorf("near ft: unsupported schema_version %d", plan.SchemaVersion)
	}
	snd := NormalizeAddress(plan.SignerID)
	if err := ValidateAddress(snd); err != nil {
		return fmt.Errorf("near ft: signer_id: %w", err)
	}
	if snd != plan.SignerID {
		return fmt.Errorf("near ft: signer_id must be normalized implicit")
	}
	ft := NormalizeAccountID(plan.FTContract)
	if err := ValidateAccountID(ft); err != nil {
		return fmt.Errorf("near ft: ft_contract: %w", err)
	}
	if ft != plan.FTContract {
		return fmt.Errorf("near ft: ft_contract must be normalized")
	}
	rcv := NormalizeAddress(plan.ReceiverID)
	if err := ValidateAddress(rcv); err != nil {
		return fmt.Errorf("near ft: receiver_id: %w", err)
	}
	if rcv != plan.ReceiverID {
		return fmt.Errorf("near ft: receiver_id must be normalized implicit")
	}
	if snd == rcv {
		return fmt.Errorf("near ft: signer_id and receiver_id must differ")
	}
	if snd == ft {
		return fmt.Errorf("near ft: signer_id must differ from ft_contract")
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return fmt.Errorf("near ft: public_key: %w", err)
	}
	wantAddr, err := AddressFromPubKey(pub)
	if err != nil {
		return err
	}
	if wantAddr != snd {
		return fmt.Errorf("near ft: public_key does not match signer_id")
	}
	if _, err := parseUintDecimal("nonce", plan.Nonce); err != nil {
		return err
	}
	if _, err := DecodeBase58Hash32(plan.BlockHash); err != nil {
		return fmt.Errorf("near ft: block_hash: %w", err)
	}
	if _, err := parsePositiveDecimal("amount", plan.Amount); err != nil {
		return err
	}
	if strings.TrimSpace(plan.Gas) == "" {
		return fmt.Errorf("near ft: gas required")
	}
	if _, err := parsePositiveDecimal("gas", plan.Gas); err != nil {
		return err
	}
	if strings.TrimSpace(plan.AttachedDeposit) != FTAttachedDepositYocto {
		return fmt.Errorf("near ft: attached_deposit must be %s yocto", FTAttachedDepositYocto)
	}
	if d := strings.TrimSpace(plan.ReplacesPlanDigest); d != "" {
		if len(d) != 64 {
			return fmt.Errorf("near ft: replaces_plan_digest must be 64 hex")
		}
		if _, err := hex.DecodeString(d); err != nil {
			return fmt.Errorf("near ft: replaces_plan_digest: %w", err)
		}
	}
	return nil
}

// NormalizeAccountID lowercases and trims a NEAR account id.
func NormalizeAccountID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// ValidateAccountID accepts implicit hex or named accounts (for FT contracts).
func ValidateAccountID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("near: empty account id")
	}
	if NormalizeAddress(id) != "" {
		return nil
	}
	if len(id) < 2 || len(id) > 64 {
		return fmt.Errorf("near: account id length")
	}
	if id[0] == '.' || id[len(id)-1] == '.' || strings.Contains(id, "..") {
		return fmt.Errorf("near: invalid account id dots")
	}
	for _, c := range id {
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("near: invalid account id char")
		}
	}
	return nil
}

func EncodeFTTransferArgsJSON(receiverID, amount string) ([]byte, error) {
	receiverID = NormalizeAddress(receiverID)
	if err := ValidateAddress(receiverID); err != nil {
		return nil, fmt.Errorf("near ft args: receiver_id: %w", err)
	}
	if _, err := parsePositiveDecimal("amount", amount); err != nil {
		return nil, err
	}
	return json.Marshal(ftTransferArgs{
		ReceiverID: receiverID,
		Amount:     strings.TrimSpace(amount),
		Memo:       nil,
	})
}

func encodeFunctionCallActionBorsh(method string, args []byte, gas uint64, deposit *big.Int) ([]byte, error) {
	method = strings.TrimSpace(method)
	if method == "" {
		return nil, fmt.Errorf("near function_call: method required")
	}
	if args == nil {
		args = []byte{}
	}
	if deposit == nil || deposit.Sign() < 0 {
		return nil, fmt.Errorf("near function_call: deposit must be non-negative")
	}
	var buf []byte
	buf = append(buf, ActionTagFunctionCall)
	borshString(&buf, method)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(args)))
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, args...)
	borshU64(&buf, gas)
	if err := borshU128(&buf, deposit); err != nil {
		return nil, err
	}
	return buf, nil
}

// EncodeUnsignedFTTransactionBorsh encodes unsigned FT function-call transaction.
func EncodeUnsignedFTTransactionBorsh(plan FTTransferPlan) ([]byte, error) {
	if err := ValidateFTPlan(plan); err != nil {
		return nil, err
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return nil, err
	}
	nonce, err := parseUintDecimal("nonce", plan.Nonce)
	if err != nil {
		return nil, err
	}
	blockHash, err := DecodeBase58Hash32(plan.BlockHash)
	if err != nil {
		return nil, err
	}
	gas, err := parseUintDecimal("gas", plan.Gas)
	if err != nil {
		return nil, err
	}
	deposit, err := parsePositiveDecimal("attached_deposit", plan.AttachedDeposit)
	if err != nil {
		return nil, err
	}
	args, err := EncodeFTTransferArgsJSON(plan.ReceiverID, plan.Amount)
	if err != nil {
		return nil, err
	}
	action, err := encodeFunctionCallActionBorsh("ft_transfer", args, gas, deposit)
	if err != nil {
		return nil, err
	}
	var buf []byte
	borshString(&buf, plan.SignerID)
	buf = append(buf, 0)
	buf = append(buf, pub...)
	borshU64(&buf, nonce)
	borshString(&buf, plan.FTContract)
	buf = append(buf, blockHash...)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], 1)
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, action...)
	return buf, nil
}

func EncodeSignedFTTransactionBorsh(plan FTTransferPlan, sig []byte) ([]byte, error) {
	if len(sig) != 64 {
		return nil, fmt.Errorf("near ft: ed25519 signature len %d", len(sig))
	}
	tx, err := EncodeUnsignedFTTransactionBorsh(plan)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(tx)+1+64)
	out = append(out, tx...)
	out = append(out, 0)
	out = append(out, sig...)
	return out, nil
}

// PrepareFT builds unsigned Borsh digest for NEP-141 ft_transfer.
func PrepareFT(plan FTTransferPlan) (Prepared, error) {
	if err := ValidateFTPlan(plan); err != nil {
		return Prepared{}, err
	}
	raw, err := EncodeUnsignedFTTransactionBorsh(plan)
	if err != nil {
		return Prepared{}, err
	}
	sum := sha256.Sum256(raw)
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        sum[:],
			ExpectedSender: plan.SignerID,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadDigest,
		}},
		UnsignedBorsh: raw,
		DigestHex:     hex.EncodeToString(sum[:]),
		SignerID:      plan.SignerID,
		ReceiverID:    plan.ReceiverID,
		Nonce:         plan.Nonce,
		Network:       plan.Network,
	}, nil
}

// AssembleFT attaches signature and returns SignedTxWire JSON.
func AssembleFT(plan FTTransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareFT(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("near ft: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("near ft: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return nil, err
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("near ft: signature len %d", len(sig))
	}
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return nil, errors.New("near ft: ed25519 verify failed")
	}
	raw, err := EncodeSignedFTTransactionBorsh(plan, sig)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(raw)
	wire := SignedTxWire{
		SignedTxnB64: base64.StdEncoding.EncodeToString(raw),
		TxHash:       EncodeBase58(h[:]),
	}
	return jsonMarshal(wire)
}

// VerifySignedFT checks wire against frozen FT plan.
func VerifySignedFT(raw []byte, plan FTTransferPlan) error {
	prepared, err := PrepareFT(plan)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New("near ft: empty signed transaction")
	}
	var wire SignedTxWire
	if err := jsonUnmarshal(raw, &wire); err != nil {
		return fmt.Errorf("near ft: decode wire: %w", err)
	}
	signed, err := base64.StdEncoding.DecodeString(wire.SignedTxnB64)
	if err != nil {
		return fmt.Errorf("near ft: signed_txn_b64: %w", err)
	}
	if len(signed) < len(prepared.UnsignedBorsh)+1+64 {
		return errors.New("near ft: signed txn too short")
	}
	if string(signed[:len(prepared.UnsignedBorsh)]) != string(prepared.UnsignedBorsh) {
		return errors.New("near ft: unsigned txn Borsh diverges from Prepare")
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return err
	}
	sig := signed[len(prepared.UnsignedBorsh)+1:]
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return errors.New("near ft: signature rejected")
	}
	return nil
}
