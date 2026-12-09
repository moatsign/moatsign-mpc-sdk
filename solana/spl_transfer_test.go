package solana_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	gosolana "github.com/gagliardetto/solana-go"
	"github.com/moatsign/moatsign-mpc-sdk/solana"
)

func TestSPLTransferPrepareAssembleVerify(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	feePayer := gosolana.PublicKeyFromBytes(priv.Public().(ed25519.PublicKey))
	_, destPriv, _ := ed25519.GenerateKey(rand.Reader)
	destOwner := gosolana.PublicKeyFromBytes(destPriv.Public().(ed25519.PublicKey))
	mint := gosolana.NewWallet().PublicKey()
	srcATA, _, err := gosolana.FindAssociatedTokenAddress(feePayer, mint)
	if err != nil {
		t.Fatal(err)
	}
	dstATA, _, err := gosolana.FindAssociatedTokenAddress(destOwner, mint)
	if err != nil {
		t.Fatal(err)
	}
	blockhash := gosolana.HashFromBytes(make([]byte, 32))

	plan := solana.SPLTransferPlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindSPLTransfer,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		SourceATA: srcATA.String(), DestinationATA: dstATA.String(),
		DestinationOwner: destOwner.String(), Mint: mint.String(), Amount: 42,
	}
	prepared, err := solana.PrepareSPL(plan)
	if err != nil {
		t.Fatalf("PrepareSPL: %v", err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := solana.AssembleSPL(plan, []solana.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatalf("AssembleSPL: %v", err)
	}
	if err := solana.VerifySignedSPL(raw, plan); err != nil {
		t.Fatalf("VerifySignedSPL: %v", err)
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "solana-spl-transfer")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.solana_spl_transfer.smoke.v1", "package": "solana-spl-transfer",
			"honesty":   "localnet SPL Token transfer with ATAs pre-existing; distinct from spl_withdrawal/ata_create/ata_close (solana-spl-ata); NOT mainnet verified",
			"plan_kind": solana.PlanKindSPLTransfer, "ata_prerequisite": "must_exist",
			"fee_payer": feePayer.String(), "source_ata": srcATA.String(), "destination_ata": dstATA.String(),
			"mint": mint.String(), "amount": 42, "verified": true, "occupancy_kind": "solana.account",
			"related_advanced": []string{"spl_withdrawal", "ata_create", "ata_close"},
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "spl-smoke-summary.json"), append(body, '\n'), 0o644)
	}
}

func TestSPLTransferNegatives(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	feePayer := gosolana.PublicKeyFromBytes(priv.Public().(ed25519.PublicKey))
	_, destPriv, _ := ed25519.GenerateKey(rand.Reader)
	destOwner := gosolana.PublicKeyFromBytes(destPriv.Public().(ed25519.PublicKey))
	mint := gosolana.NewWallet().PublicKey()
	srcATA, _, _ := gosolana.FindAssociatedTokenAddress(feePayer, mint)
	dstATA, _, _ := gosolana.FindAssociatedTokenAddress(destOwner, mint)
	blockhash := gosolana.HashFromBytes(make([]byte, 32))
	base := solana.SPLTransferPlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindSPLTransfer,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		SourceATA: srcATA.String(), DestinationATA: dstATA.String(),
		DestinationOwner: destOwner.String(), Mint: mint.String(), Amount: 42,
	}
	results := []map[string]any{}
	bad := base
	bad.SourceATA = dstATA.String()
	if _, err := solana.PrepareSPL(bad); err == nil {
		t.Fatal("accepted wrong source ATA")
	} else {
		results = append(results, map[string]any{"case": "wrong_source_ata", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.Amount = 0
	if _, err := solana.PrepareSPL(bad); err == nil {
		t.Fatal("accepted zero amount")
	} else {
		results = append(results, map[string]any{"case": "zero_amount", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.PlanKind = ""
	if _, err := solana.PrepareSPL(bad); err == nil {
		t.Fatal("accepted empty planKind")
	} else {
		results = append(results, map[string]any{"case": "empty_plan_kind", "prepare_rejected": true, "error": err.Error()})
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "solana-spl-transfer")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{"schema": "moatsign.solana_spl_transfer.negative.v1", "package": "solana-spl-transfer", "results": results}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "spl-negative.json"), append(body, '\n'), 0o644)
	}
}
