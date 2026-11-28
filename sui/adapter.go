package sui

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Prepare builds TransactionData BCS and returns the intent digest as the sole
// Ed25519 signing payload.
func Prepare(plan TransferPlan) (Prepared, error) {
	digest, txBytes, err := IntentDigestOfPlan(plan)
	if err != nil {
		return Prepared{}, err
	}
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        digest,
			ExpectedSender: plan.Sender,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadIntentDigest,
		}},
		TxBytes:         txBytes,
		IntentDigestHex: hex.EncodeToString(digest),
		Sender:          plan.Sender,
		Recipient:       plan.Recipient,
		Amount:          plan.Amount,
		GasObjectID:     plan.GasObjectID,
		GasVersion:      plan.GasVersion,
		GasDigest:       plan.GasDigest,
	}, nil
}

// Assemble attaches one 64-byte Ed25519 signature and returns SignedTxWire JSON.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("sui: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("sui: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	sig := signatures[0].Sig
	if err := verifyIntent(pub, prepared.Inputs[0].Payload, sig); err != nil {
		return nil, err
	}
	serialized, err := SerializeSignature(sig, pub)
	if err != nil {
		return nil, err
	}
	wire := SignedTxWire{
		TxBytesBase64:   base64.StdEncoding.EncodeToString(prepared.TxBytes),
		SignatureBase64: base64.StdEncoding.EncodeToString(serialized),
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// VerifySigned checks the wire envelope signature and frozen plan fields.
func VerifySigned(raw []byte, plan TransferPlan) error {
	if len(raw) == 0 {
		return errors.New("sui: empty signed transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	var wire SignedTxWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return fmt.Errorf("sui: decode wire: %w", err)
	}
	if wire.TxBytesBase64 == "" || wire.SignatureBase64 == "" {
		return errors.New("sui: incomplete signed wire")
	}
	txBytes, err := base64.StdEncoding.DecodeString(wire.TxBytesBase64)
	if err != nil {
		return fmt.Errorf("sui: tx_bytes_base64: %w", err)
	}
	if string(txBytes) != string(prepared.TxBytes) {
		return errors.New("sui: transaction BCS diverges from Prepare")
	}
	ser, err := base64.StdEncoding.DecodeString(wire.SignatureBase64)
	if err != nil {
		return fmt.Errorf("sui: signature_base64: %w", err)
	}
	sig, pub, err := ParseSerializedSignature(ser)
	if err != nil {
		return err
	}
	wantPub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	if string(pub) != string(wantPub) {
		return errors.New("sui: serialized pubkey diverges from plan")
	}
	if err := verifyIntent(pub, prepared.Inputs[0].Payload, sig); err != nil {
		return err
	}
	// Round-trip: Assemble with the same signature must be identical JSON fields.
	again, err := Assemble(plan, []Signature{{InputID: NativeInputID, Sig: sig}})
	if err != nil {
		return err
	}
	var againWire SignedTxWire
	if err := json.Unmarshal(again, &againWire); err != nil {
		return err
	}
	if againWire.TxBytesBase64 != wire.TxBytesBase64 || againWire.SignatureBase64 != wire.SignatureBase64 {
		return errors.New("sui: signed wire diverges from Assemble")
	}
	return nil
}

// DecodeSignedTxWire parses persisted public signed transaction data.
func DecodeSignedTxWire(s string) (SignedTxWire, error) {
	var wire SignedTxWire
	if err := json.Unmarshal([]byte(s), &wire); err != nil {
		return SignedTxWire{}, err
	}
	if wire.TxBytesBase64 == "" || wire.SignatureBase64 == "" {
		return SignedTxWire{}, errors.New("sui: incomplete signed wire")
	}
	return wire, nil
}
