package solana

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"

	"github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/programs/token"
)

// PlanKindSPLTransfer identifies classic SPL Token transfer with ATAs already existing.
// Distinct from PlanKindSPLWithdrawal (CreateIdempotent+TransferChecked) / ata_create / ata_close.
const PlanKindSPLTransfer = "spl_transfer"

// SPLTransferPlan freezes an SPL Token transfer (Tokenkeg Transfer) assuming
// source and destination ATAs already exist. Fee payer owns Source ATA.
type SPLTransferPlan struct {
	Network          string `json:"network,omitempty"`
	PlanKind         string `json:"planKind"`
	RecentBlockhash  string `json:"recentBlockhash"`
	FeePayerPubKey   string `json:"feePayerPubKey"`
	SourceATA        string `json:"sourceAta"`
	DestinationATA   string `json:"destinationAta"`
	DestinationOwner string `json:"destinationOwner"`
	Mint             string `json:"mint"`
	Amount           uint64 `json:"amount"`
}

// PreparedSPL is Prepare result for SPL transfer.
type PreparedSPL struct {
	Inputs           []SigningInput
	FeePayer         string
	SourceATA        string
	DestinationATA   string
	DestinationOwner string
	Mint             string
	Amount           uint64
}

// PrepareSPL builds the legacy Token Program Transfer message.
func PrepareSPL(plan SPLTransferPlan) (PreparedSPL, error) {
	tx, msgBytes, feePayer, err := buildSPLTransfer(plan)
	if err != nil {
		return PreparedSPL{}, err
	}
	_ = tx
	return PreparedSPL{
		Inputs: []SigningInput{{
			InputID:        "0",
			Payload:        msgBytes,
			ExpectedSender: feePayer.String(),
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadMessage,
		}},
		FeePayer:         feePayer.String(),
		SourceATA:        strings.TrimSpace(plan.SourceATA),
		DestinationATA:   strings.TrimSpace(plan.DestinationATA),
		DestinationOwner: strings.TrimSpace(plan.DestinationOwner),
		Mint:             strings.TrimSpace(plan.Mint),
		Amount:           plan.Amount,
	}, nil
}

// AssembleSPL attaches one Ed25519 signature and returns wire tx bytes.
func AssembleSPL(plan SPLTransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareSPL(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("solana spl: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("solana spl: signature inputID mismatch")
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("solana spl: signature len %d", len(sig))
	}
	tx, msgBytes, feePayer, err := buildSPLTransfer(plan)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(feePayer[:], msgBytes, sig) {
		return nil, errors.New("solana spl: ed25519 verify failed for fee payer")
	}
	var sigArr solana.Signature
	copy(sigArr[:], sig)
	tx.Signatures = []solana.Signature{sigArr}
	return tx.MarshalBinary()
}

// VerifySignedSPL checks signature and frozen SPL plan fields.
func VerifySignedSPL(rawTx []byte, plan SPLTransferPlan) error {
	if len(rawTx) == 0 {
		return errors.New("solana spl: empty raw transaction")
	}
	prepared, err := PrepareSPL(plan)
	if err != nil {
		return err
	}
	tx, err := solana.TransactionFromBytes(rawTx)
	if err != nil {
		return fmt.Errorf("solana spl: decode tx: %w", err)
	}
	if len(tx.Signatures) != 1 {
		return fmt.Errorf("solana spl: signature count %d, want 1", len(tx.Signatures))
	}
	msgBytes, err := tx.Message.MarshalBinary()
	if err != nil {
		return fmt.Errorf("solana spl: marshal message: %w", err)
	}
	if string(msgBytes) != string(prepared.Inputs[0].Payload) {
		return errors.New("solana spl: message bytes diverge from Prepare")
	}
	feePayer := tx.Message.AccountKeys[0]
	if feePayer.String() != prepared.FeePayer {
		return fmt.Errorf("solana spl: fee payer %s, want %s", feePayer, prepared.FeePayer)
	}
	if !ed25519.Verify(feePayer[:], msgBytes, tx.Signatures[0][:]) {
		return errors.New("solana spl: signature rejected")
	}
	return nil
}

func validateSPLPlan(plan SPLTransferPlan) error {
	if strings.TrimSpace(plan.PlanKind) != PlanKindSPLTransfer {
		return fmt.Errorf("solana spl: planKind must be %q", PlanKindSPLTransfer)
	}
	if plan.Amount == 0 {
		return errors.New("solana spl: amount must be > 0")
	}
	feePayer, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	if err != nil {
		return fmt.Errorf("solana spl: fee payer: %w", err)
	}
	mint, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Mint))
	if err != nil {
		return fmt.Errorf("solana spl: mint: %w", err)
	}
	destOwner, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.DestinationOwner))
	if err != nil {
		return fmt.Errorf("solana spl: destination owner: %w", err)
	}
	if destOwner.Equals(feePayer) {
		return errors.New("solana spl: destination owner must differ from fee payer")
	}
	srcWant, _, err := solana.FindAssociatedTokenAddress(feePayer, mint)
	if err != nil {
		return fmt.Errorf("solana spl: derive source ATA: %w", err)
	}
	if srcWant.String() != strings.TrimSpace(plan.SourceATA) {
		return fmt.Errorf("solana spl: sourceAta is not fee_payer ATA for mint")
	}
	dstWant, _, err := solana.FindAssociatedTokenAddress(destOwner, mint)
	if err != nil {
		return fmt.Errorf("solana spl: derive dest ATA: %w", err)
	}
	if dstWant.String() != strings.TrimSpace(plan.DestinationATA) {
		return fmt.Errorf("solana spl: destinationAta is not destination_owner ATA for mint")
	}
	if _, err := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash)); err != nil {
		return fmt.Errorf("solana spl: blockhash: %w", err)
	}
	return nil
}

func buildSPLTransfer(plan SPLTransferPlan) (*solana.Transaction, []byte, solana.PublicKey, error) {
	if err := validateSPLPlan(plan); err != nil {
		return nil, nil, solana.PublicKey{}, err
	}
	feePayer, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	source, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.SourceATA))
	dest, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.DestinationATA))
	blockhash, _ := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash))

	ix := token.NewTransferInstruction(plan.Amount, source, dest, feePayer, nil).Build()
	tx, err := solana.NewTransaction(
		[]solana.Instruction{ix},
		blockhash,
		solana.TransactionPayer(feePayer),
	)
	if err != nil {
		return nil, nil, solana.PublicKey{}, fmt.Errorf("solana spl: new tx: %w", err)
	}
	msgBytes, err := tx.Message.MarshalBinary()
	if err != nil {
		return nil, nil, solana.PublicKey{}, fmt.Errorf("solana spl: marshal message: %w", err)
	}
	return tx, msgBytes, feePayer, nil
}
