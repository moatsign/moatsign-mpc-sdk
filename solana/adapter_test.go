package solana_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/gagliardetto/solana-go"
	sdksol "github.com/moatsign/moatsign-mpc-sdk/solana"
)

func TestPrepareAssembleVerifySingleKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	feePayer, err := sdksol.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	recip := solana.NewWallet().PublicKey().String()
	// Deterministic fake recent blockhash (32 bytes of 7).
	var bh solana.Hash
	for i := range bh {
		bh[i] = 7
	}
	plan := sdksol.TransferPlan{
		RecentBlockhash: bh.String(),
		FeePayerPubKey:  feePayer,
		RecipientPubKey: recip,
		Lamports:        1_000_000,
	}
	prepared, err := sdksol.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := sdksol.Assemble(plan, []sdksol.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := sdksol.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}
