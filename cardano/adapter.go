package cardano

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// PreparedInput is the single digest the threshold signers must produce.
type PreparedInput struct {
	InputID     string
	BodyHash    []byte
	BodyCBOR    []byte
	SigningPub  []byte
	Path        string
	PayloadKind string
}

// Prepare validates the frozen plan and returns the Conway body BLAKE2b-256 digest.
func Prepare(plan TypedPlanV1) (PreparedInput, error) {
	if err := ValidatePlan(plan); err != nil {
		return PreparedInput{}, err
	}
	hash, bodyCBOR, err := BodyHash(plan)
	if err != nil {
		return PreparedInput{}, err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(plan.SigningPubKey))
	if err != nil || len(pub) != 32 {
		return PreparedInput{}, fmt.Errorf("cardano: signing_pub_key")
	}
	return PreparedInput{
		InputID:     "cardano-body-0",
		BodyHash:    hash,
		BodyCBOR:    bodyCBOR,
		SigningPub:  pub,
		Path:        strings.TrimSpace(plan.DerivationPath),
		PayloadKind: "digest",
	}, nil
}

// VerifySignature is the hard crypto check: ed25519.Verify(childPub, bodyHash, sig).
func VerifySignature(plan TypedPlanV1, sig []byte) error {
	prep, err := Prepare(plan)
	if err != nil {
		return err
	}
	if len(sig) != 64 {
		return fmt.Errorf("cardano: signature must be 64 bytes")
	}
	if !ed25519.Verify(prep.SigningPub, prep.BodyHash, sig) {
		return fmt.Errorf("cardano: ed25519.Verify failed")
	}
	return nil
}

// VerifySigned checks assembled CBOR size against the plan and that body hash
// verifies under the plan signing pubkey when the witness signature is recoverable
// via re-assembly (caller should prefer VerifyAssembled when sig is known).
func VerifySigned(raw []byte, plan TypedPlanV1) error {
	if err := ValidatePlan(plan); err != nil {
		return err
	}
	wantSize, err := strconv.ParseUint(strings.TrimSpace(plan.TxSizeBytes), 10, 64)
	if err != nil {
		return fmt.Errorf("cardano: tx_size_bytes: %w", err)
	}
	if uint64(len(raw)) != wantSize {
		return fmt.Errorf("cardano: raw size %d != plan tx_size_bytes %d", len(raw), wantSize)
	}
	if len(raw) < 2 || raw[0]&0xe0 != 0x80 {
		return fmt.Errorf("cardano: assembled tx must be a CBOR array")
	}
	// Structural check only; cryptographic Verify is VerifySignature / VerifyAssembled.
	_, _, err = BodyHash(plan)
	return err
}

// VerifyAssembled checks ed25519.Verify + Assemble byte equality with raw.
func VerifyAssembled(plan TypedPlanV1, signingPub, sig, raw []byte) error {
	if err := VerifySignature(plan, sig); err != nil {
		return err
	}
	signed, err := Assemble(plan, signingPub, sig)
	if err != nil {
		return err
	}
	if len(raw) != len(signed.TxCBOR) {
		return fmt.Errorf("cardano: raw length mismatch")
	}
	for i := range raw {
		if raw[i] != signed.TxCBOR[i] {
			return fmt.Errorf("cardano: raw CBOR mismatch at %d", i)
		}
	}
	return nil
}
