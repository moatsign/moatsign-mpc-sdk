package aptos

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Prepare builds RawTransaction BCS and returns the domain-prefixed signing message.
func Prepare(plan TransferPlan) (Prepared, error) {
	if err := ValidatePlan(plan); err != nil {
		return Prepared{}, err
	}
	return prepareValidated(plan)
}

// PrepareMovement is used by package movement after movement ValidatePlan.
func PrepareMovement(plan TransferPlan) (Prepared, error) {
	if err := ValidateMovementPlan(plan); err != nil {
		return Prepared{}, err
	}
	return prepareValidated(plan)
}

func prepareValidated(plan TransferPlan) (Prepared, error) {
	raw, err := EncodeRawTransactionBCS(plan)
	if err != nil {
		return Prepared{}, err
	}
	msg := SigningMessage(raw)
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        msg,
			ExpectedSender: plan.FromAddress,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadSigningMsg,
		}},
		RawTxnBCS:         raw,
		SigningMessageHex: hex.EncodeToString(msg),
		FromAddress:       plan.FromAddress,
		ToAddress:         plan.ToAddress,
		Amount:            plan.Amount,
		SequenceNumber:    plan.SequenceNumber,
		ChainID:           plan.ChainID,
		Network:           plan.Network,
	}, nil
}

// Assemble attaches one 64-byte Ed25519 signature and returns SignedTxWire JSON.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	return assemblePrepared(plan, prepared, signatures)
}

// AssembleMovement mirrors Assemble after movement validation.
func AssembleMovement(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareMovement(plan)
	if err != nil {
		return nil, err
	}
	return assemblePrepared(plan, prepared, signatures)
}

func assemblePrepared(plan TransferPlan, prepared Prepared, signatures []Signature) ([]byte, error) {
	if len(signatures) != 1 {
		return nil, fmt.Errorf("aptos: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("aptos: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("aptos: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return nil, errors.New("aptos: ed25519 verify failed")
	}
	wire := SignedTxWire{
		RawTxnBCSHex: hex.EncodeToString(prepared.RawTxnBCS),
		PublicKeyHex: hex.EncodeToString(pub),
		SignatureHex: hex.EncodeToString(sig),
	}
	return json.Marshal(wire)
}

// VerifySigned checks the wire envelope signature and frozen plan fields.
func VerifySigned(raw []byte, plan TransferPlan) error {
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	return verifyPrepared(raw, plan, prepared)
}

// VerifySignedMovement mirrors VerifySigned for movement plans.
func VerifySignedMovement(raw []byte, plan TransferPlan) error {
	prepared, err := PrepareMovement(plan)
	if err != nil {
		return err
	}
	return verifyPrepared(raw, plan, prepared)
}

func verifyPrepared(raw []byte, plan TransferPlan, prepared Prepared) error {
	if len(raw) == 0 {
		return errors.New("aptos: empty signed transaction")
	}
	var wire SignedTxWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return fmt.Errorf("aptos: decode wire: %w", err)
	}
	if wire.RawTxnBCSHex == "" || wire.PublicKeyHex == "" || wire.SignatureHex == "" {
		return errors.New("aptos: incomplete signed wire")
	}
	rawTxn, err := hex.DecodeString(wire.RawTxnBCSHex)
	if err != nil {
		return fmt.Errorf("aptos: raw_txn_bcs_hex: %w", err)
	}
	if string(rawTxn) != string(prepared.RawTxnBCS) {
		return errors.New("aptos: raw txn BCS diverges from Prepare")
	}
	pub, err := hex.DecodeString(wire.PublicKeyHex)
	if err != nil || len(pub) != 32 {
		return fmt.Errorf("aptos: public_key_hex invalid")
	}
	if hex.EncodeToString(pub) != plan.SigningPubKeyHex {
		return errors.New("aptos: public key diverges from plan")
	}
	sig, err := hex.DecodeString(wire.SignatureHex)
	if err != nil || len(sig) != 64 {
		return fmt.Errorf("aptos: signature_hex invalid")
	}
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return errors.New("aptos: signature rejected by crypto/ed25519")
	}
	return nil
}
