package near

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// Prepare builds unsigned Borsh and returns the SHA-256 digest to sign.
func Prepare(plan TransferPlan) (Prepared, error) {
	if err := ValidatePlan(plan); err != nil {
		return Prepared{}, err
	}
	raw, err := EncodeUnsignedTransactionBorsh(plan)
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

// Assemble attaches one 64-byte Ed25519 signature and returns SignedTxWire JSON.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("near: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("near: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return nil, err
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("near: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return nil, errors.New("near: ed25519 verify failed")
	}
	raw, err := EncodeSignedTransactionBorsh(plan, sig)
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

// VerifySigned checks the wire envelope against the frozen plan.
func VerifySigned(raw []byte, plan TransferPlan) error {
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New("near: empty signed transaction")
	}
	var wire SignedTxWire
	if err := jsonUnmarshal(raw, &wire); err != nil {
		return fmt.Errorf("near: decode wire: %w", err)
	}
	if wire.SignedTxnB64 == "" || wire.TxHash == "" {
		return errors.New("near: incomplete signed wire")
	}
	signed, err := base64.StdEncoding.DecodeString(wire.SignedTxnB64)
	if err != nil {
		return fmt.Errorf("near: signed_txn_b64: %w", err)
	}
	if len(signed) < len(prepared.UnsignedBorsh)+1+64 {
		return errors.New("near: signed txn too short")
	}
	if string(signed[:len(prepared.UnsignedBorsh)]) != string(prepared.UnsignedBorsh) {
		return errors.New("near: unsigned txn Borsh diverges from Prepare")
	}
	if signed[len(prepared.UnsignedBorsh)] != 0 {
		return errors.New("near: signature variant must be ED25519")
	}
	sig := signed[len(prepared.UnsignedBorsh)+1:]
	if len(sig) != 64 {
		return fmt.Errorf("near: signature trailer len %d", len(sig))
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return errors.New("near: signature rejected by crypto/ed25519")
	}
	h := sha256.Sum256(signed)
	wantHash := EncodeBase58(h[:])
	if wire.TxHash != wantHash {
		return fmt.Errorf("near: tx_hash mismatch got %s want %s", wire.TxHash, wantHash)
	}
	return nil
}
