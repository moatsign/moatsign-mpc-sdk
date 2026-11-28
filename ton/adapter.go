package ton

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
)

// Prepare builds the Wallet V5R1 external-sign body and returns its cell hash
// as the sole Ed25519 signing payload.
func Prepare(plan TransferPlan) (Prepared, error) {
	built, err := buildTransfer(plan)
	if err != nil {
		return Prepared{}, err
	}
	hash := append([]byte(nil), built.bodyHash...)
	from := NormalizeAddress(plan.FromAddress)
	to := NormalizeAddress(plan.ToAddress)
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        hash,
			ExpectedSender: from,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadDigest,
		}},
		From:     from,
		To:       to,
		Amount:   plan.AmountNanoTON,
		Seqno:    plan.Seqno,
		BodyHash: hash,
	}, nil
}

// Assemble attaches one 64-byte Ed25519 signature and returns the external-message BOC.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("ton: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("ton: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("ton: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}
	built, err := buildTransfer(plan)
	if err != nil {
		return nil, err
	}
	return assembleBOC(built, sig)
}

// VerifySigned checks the BOC signature against the plan cell hash and pubkey.
func VerifySigned(boc []byte, plan TransferPlan) error {
	if len(boc) == 0 {
		return errors.New("ton: empty boc")
	}
	prepared, err := Prepare(plan)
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
		return errors.New("ton: signature rejected by crypto/ed25519")
	}
	// Round-trip: Assemble with the extracted sig must match wire BOC.
	again, err := Assemble(plan, []Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		return fmt.Errorf("ton: re-assemble: %w", err)
	}
	if !bytes.Equal(again, boc) {
		return errors.New("ton: boc diverges from Assemble(plan, sig)")
	}
	return nil
}
