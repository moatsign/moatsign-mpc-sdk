package solana

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"

	"github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/programs/system"
)

// Prepare builds the legacy SystemProgram transfer message and returns its
// marshaled bytes as the sole Ed25519 signing payload.
func Prepare(plan TransferPlan) (Prepared, error) {
	tx, msgBytes, feePayer, recipient, err := buildTransfer(plan)
	if err != nil {
		return Prepared{}, err
	}
	_ = tx
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        "0",
			Payload:        msgBytes,
			ExpectedSender: feePayer.String(),
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadMessage,
		}},
		FeePayer:  feePayer.String(),
		Recipient: recipient.String(),
		Lamports:  plan.Lamports,
	}, nil
}

// Assemble attaches one 64-byte Ed25519 signature and returns wire transaction bytes.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("solana: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("solana: signature inputID %q, want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("solana: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}

	tx, msgBytes, feePayer, _, err := buildTransfer(plan)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(feePayer[:], msgBytes, sig) {
		return nil, errors.New("solana: ed25519 verify failed for fee payer")
	}
	var sigArr solana.Signature
	copy(sigArr[:], sig)
	tx.Signatures = []solana.Signature{sigArr}
	return tx.MarshalBinary()
}

// VerifySigned checks the transaction signature and frozen plan fields.
func VerifySigned(rawTx []byte, plan TransferPlan) error {
	if len(rawTx) == 0 {
		return errors.New("solana: empty raw transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	tx, err := solana.TransactionFromBytes(rawTx)
	if err != nil {
		return fmt.Errorf("solana: decode tx: %w", err)
	}
	if len(tx.Signatures) != 1 {
		return fmt.Errorf("solana: signature count %d, want 1", len(tx.Signatures))
	}
	msgBytes, err := tx.Message.MarshalBinary()
	if err != nil {
		return fmt.Errorf("solana: marshal message: %w", err)
	}
	if string(msgBytes) != string(prepared.Inputs[0].Payload) {
		return errors.New("solana: message bytes diverge from Prepare")
	}
	feePayer := tx.Message.AccountKeys[0]
	if feePayer.String() != prepared.FeePayer {
		return fmt.Errorf("solana: fee payer %s, want %s", feePayer, prepared.FeePayer)
	}
	if !ed25519.Verify(feePayer[:], msgBytes, tx.Signatures[0][:]) {
		return errors.New("solana: signature rejected by crypto/ed25519")
	}
	return nil
}

func buildTransfer(plan TransferPlan) (*solana.Transaction, []byte, solana.PublicKey, solana.PublicKey, error) {
	if plan.Lamports == 0 {
		return nil, nil, solana.PublicKey{}, solana.PublicKey{}, errors.New("solana: lamports must be > 0")
	}
	feePayer, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	if err != nil {
		return nil, nil, solana.PublicKey{}, solana.PublicKey{}, fmt.Errorf("solana: fee payer: %w", err)
	}
	recipient, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.RecipientPubKey))
	if err != nil {
		return nil, nil, solana.PublicKey{}, solana.PublicKey{}, fmt.Errorf("solana: recipient: %w", err)
	}
	blockhash, err := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash))
	if err != nil {
		return nil, nil, solana.PublicKey{}, solana.PublicKey{}, fmt.Errorf("solana: blockhash: %w", err)
	}

	ix := system.NewTransferInstruction(plan.Lamports, feePayer, recipient).Build()
	tx, err := solana.NewTransaction(
		[]solana.Instruction{ix},
		blockhash,
		solana.TransactionPayer(feePayer),
	)
	if err != nil {
		return nil, nil, solana.PublicKey{}, solana.PublicKey{}, fmt.Errorf("solana: new tx: %w", err)
	}
	msgBytes, err := tx.Message.MarshalBinary()
	if err != nil {
		return nil, nil, solana.PublicKey{}, solana.PublicKey{}, fmt.Errorf("solana: marshal message: %w", err)
	}
	return tx, msgBytes, feePayer, recipient, nil
}
