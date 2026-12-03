package hedera

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Prepare builds TransactionBody bytes and returns them as the signing payload.
func Prepare(plan TransferPlan) (Prepared, error) {
	fr, err := freezePlan(plan)
	if err != nil {
		return Prepared{}, err
	}
	body := encodeTransactionBody(fr)
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        append([]byte(nil), body...),
			ExpectedSender: plan.Payer,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadMessage,
		}},
		Payer:          plan.Payer,
		From:           plan.From,
		To:             plan.To,
		AmountTinybars: plan.AmountTinybars,
		Memo:           fr.memo,
		ToSign:         body,
	}, nil
}

// Assemble attaches one Ed25519 signature and returns SignedTxWire JSON.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("hedera: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("hedera: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("hedera: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, prepared.ToSign, sig) {
		return nil, fmt.Errorf("hedera: ed25519 verify failed")
	}
	fr, err := freezePlan(plan)
	if err != nil {
		return nil, err
	}
	signed := encodeSignedTransaction(prepared.ToSign, pub, sig)
	wire := SignedTxWire{
		SignedTransactionB64: base64.StdEncoding.EncodeToString(encodeTransaction(signed)),
		TransactionID:        transactionIDString(fr),
		TransactionHashHex:   transactionHash(signed),
	}
	return json.Marshal(wire)
}

// VerifySigned checks the wire envelope against the frozen plan.
func VerifySigned(raw []byte, plan TransferPlan) error {
	if len(raw) == 0 {
		return errors.New("hedera: empty signed transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	var wire SignedTxWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return fmt.Errorf("hedera: decode wire: %w", err)
	}
	if wire.SignedTransactionB64 == "" || wire.TransactionID == "" || wire.TransactionHashHex == "" {
		return errors.New("hedera: incomplete signed wire")
	}
	outer, err := base64.StdEncoding.DecodeString(wire.SignedTransactionB64)
	if err != nil {
		return fmt.Errorf("hedera: signed_transaction_b64: %w", err)
	}
	body, pub, sig, err := parseSignedArtifact(outer)
	if err != nil {
		return err
	}
	if !bytes.Equal(body, prepared.ToSign) {
		return errors.New("hedera: bodyBytes diverge from Prepare")
	}
	wantPub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	if !bytes.Equal(pub, wantPub) {
		return errors.New("hedera: pubKeyPrefix mismatch")
	}
	if !ed25519.Verify(wantPub, prepared.ToSign, sig) {
		return errors.New("hedera: signature rejected by crypto/ed25519")
	}
	fr, err := freezePlan(plan)
	if err != nil {
		return err
	}
	signed := encodeSignedTransaction(body, pub, sig)
	if wire.TransactionHashHex != transactionHash(signed) {
		return errors.New("hedera: transaction_hash_hex mismatch")
	}
	if wire.TransactionID != transactionIDString(fr) {
		return errors.New("hedera: transaction_id mismatch")
	}
	again, err := Assemble(plan, []Signature{{InputID: NativeInputID, Sig: sig}})
	if err != nil {
		return fmt.Errorf("hedera: re-assemble: %w", err)
	}
	var againWire SignedTxWire
	if err := json.Unmarshal(again, &againWire); err != nil {
		return err
	}
	if againWire.SignedTransactionB64 != wire.SignedTransactionB64 ||
		againWire.TransactionID != wire.TransactionID ||
		againWire.TransactionHashHex != wire.TransactionHashHex {
		return errors.New("hedera: signed wire diverges from Assemble")
	}
	return nil
}
