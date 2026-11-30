package algorand

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

func toSignBytes(txn []byte) []byte {
	return append([]byte("TX"), txn...)
}

func txIDFromToSign(toSign []byte) string {
	sum := sha512.Sum512_256(toSign)
	return encodeBase32(sum[:])
}

func prepareValidated(plan TransferPlan) (Prepared, error) {
	txn, err := encodePaymentTxnMsgpack(plan)
	if err != nil {
		return Prepared{}, err
	}
	toSign := toSignBytes(txn)
	note, _ := NormalizeNote(plan.Note)
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        append([]byte(nil), toSign...),
			ExpectedSender: plan.Sender,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadMessage,
		}},
		Sender:      plan.Sender,
		Receiver:    plan.Receiver,
		AmountMicro: plan.AmountMicro,
		Note:        note,
		ToSign:      toSign,
		TxnMsgpack:  txn,
	}, nil
}

// Prepare builds canonical payment bytes and returns TX‖msgpack as the signing payload.
func Prepare(plan TransferPlan) (Prepared, error) {
	if err := ValidatePlan(plan); err != nil {
		return Prepared{}, err
	}
	return prepareValidated(plan)
}

// Assemble attaches one Ed25519 signature and returns SignedTxWire JSON.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("algorand: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("algorand: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("algorand: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, prepared.ToSign, sig) {
		return nil, fmt.Errorf("algorand: ed25519 verify failed")
	}
	raw := encodeSignedPaymentMsgpack(sig, prepared.TxnMsgpack)
	wire := SignedTxWire{
		SignedTxnB64: base64.StdEncoding.EncodeToString(raw),
		TxID:         txIDFromToSign(prepared.ToSign),
	}
	return json.Marshal(wire)
}

// VerifySigned checks the wire envelope against the frozen plan.
func VerifySigned(raw []byte, plan TransferPlan) error {
	if len(raw) == 0 {
		return errors.New("algorand: empty signed transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	var wire SignedTxWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return fmt.Errorf("algorand: decode wire: %w", err)
	}
	if wire.SignedTxnB64 == "" || wire.TxID == "" {
		return errors.New("algorand: incomplete signed wire")
	}
	signedRaw, err := base64.StdEncoding.DecodeString(wire.SignedTxnB64)
	if err != nil {
		return fmt.Errorf("algorand: signed_txn_b64: %w", err)
	}
	sig, txn, err := parseSignedPaymentMsgpack(signedRaw)
	if err != nil {
		return err
	}
	if !bytes.Equal(txn, prepared.TxnMsgpack) {
		return errors.New("algorand: txn msgpack diverges from Prepare")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, prepared.ToSign, sig) {
		return errors.New("algorand: signature rejected by crypto/ed25519")
	}
	wantTxID := txIDFromToSign(prepared.ToSign)
	if wire.TxID != wantTxID {
		return fmt.Errorf("algorand: tx_id mismatch")
	}
	again, err := Assemble(plan, []Signature{{InputID: NativeInputID, Sig: sig}})
	if err != nil {
		return fmt.Errorf("algorand: re-assemble: %w", err)
	}
	var againWire SignedTxWire
	if err := json.Unmarshal(again, &againWire); err != nil {
		return err
	}
	if againWire.SignedTxnB64 != wire.SignedTxnB64 || againWire.TxID != wire.TxID {
		return errors.New("algorand: signed wire diverges from Assemble")
	}
	return nil
}