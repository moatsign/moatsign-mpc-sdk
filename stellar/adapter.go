package stellar

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/stellar/go/txnbuild"
)

// Prepare builds an unsigned payment and returns its network-domain hash.
func Prepare(plan TransferPlan) (Prepared, error) {
	tx, passphrase, err := buildPaymentTransaction(plan)
	if err != nil {
		return Prepared{}, err
	}
	hash, err := tx.Hash(passphrase)
	if err != nil {
		return Prepared{}, fmt.Errorf("stellar: hash: %w", err)
	}
	memoID, _ := NormalizeMemoID(plan.MemoID)
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        hash[:],
			ExpectedSender: plan.SourceAccount,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadDigest,
		}},
		SourceAccount: plan.SourceAccount,
		Destination:   plan.Destination,
		AmountStroops: plan.AmountStroops,
		MemoID:        memoID,
		TxHash:        hash[:],
		Network:       plan.Network,
	}, nil
}

// Assemble attaches one Ed25519 signature and returns SignedTxWire JSON.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("stellar: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("stellar: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("stellar: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return nil, fmt.Errorf("stellar: ed25519 verify failed")
	}
	tx, passphrase, err := buildPaymentTransaction(plan)
	if err != nil {
		return nil, err
	}
	signed, err := tx.AddSignatureDecorated(decoratedSignature(pub, sig))
	if err != nil {
		return nil, fmt.Errorf("stellar: attach sig: %w", err)
	}
	xdrB64, err := signed.Base64()
	if err != nil {
		return nil, fmt.Errorf("stellar: xdr: %w", err)
	}
	txHash, err := signed.HashHex(passphrase)
	if err != nil {
		return nil, fmt.Errorf("stellar: hash hex: %w", err)
	}
	wire := SignedTxWire{XDRBase64: xdrB64, TxHash: txHash}
	return json.Marshal(wire)
}

// VerifySigned checks the wire envelope against the frozen plan.
func VerifySigned(raw []byte, plan TransferPlan) error {
	if len(raw) == 0 {
		return errors.New("stellar: empty signed transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	var wire SignedTxWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return fmt.Errorf("stellar: decode wire: %w", err)
	}
	if wire.XDRBase64 == "" || wire.TxHash == "" {
		return errors.New("stellar: incomplete signed wire")
	}
	gtx, err := txnbuild.TransactionFromXDR(wire.XDRBase64)
	if err != nil {
		return fmt.Errorf("stellar: parse xdr: %w", err)
	}
	tx, ok := gtx.Transaction()
	if !ok {
		return errors.New("stellar: unexpected fee-bump envelope")
	}
	passphrase, err := NetworkPassphrase(plan.Network)
	if err != nil {
		return err
	}
	hash, err := tx.Hash(passphrase)
	if err != nil {
		return fmt.Errorf("stellar: hash: %w", err)
	}
	if !bytes.Equal(hash[:], prepared.Inputs[0].Payload) {
		return errors.New("stellar: tx hash diverges from Prepare")
	}
	if hex.EncodeToString(hash[:]) != wire.TxHash {
		return fmt.Errorf("stellar: tx_hash mismatch")
	}
	sigs := tx.Signatures()
	if len(sigs) == 0 {
		return errors.New("stellar: missing signature")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, hash[:], sigs[0].Signature) {
		return errors.New("stellar: signature rejected by crypto/ed25519")
	}
	wantMemo, err := NormalizeMemoID(plan.MemoID)
	if err != nil {
		return err
	}
	wantID, err := strconv.ParseUint(wantMemo, 10, 64)
	if err != nil {
		return err
	}
	memo := tx.Memo()
	memoID, ok := memo.(txnbuild.MemoID)
	if !ok {
		return errors.New("stellar: memo type mismatch")
	}
	if uint64(memoID) != wantID {
		return errors.New("stellar: memoId diverges from plan")
	}
	again, err := Assemble(plan, []Signature{{InputID: NativeInputID, Sig: sigs[0].Signature}})
	if err != nil {
		return fmt.Errorf("stellar: re-assemble: %w", err)
	}
	var againWire SignedTxWire
	if err := json.Unmarshal(again, &againWire); err != nil {
		return err
	}
	if againWire.XDRBase64 != wire.XDRBase64 || againWire.TxHash != wire.TxHash {
		return errors.New("stellar: signed wire diverges from Assemble")
	}
	return nil
}