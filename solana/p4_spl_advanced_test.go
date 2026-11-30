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

func TestP4SPLAdvancedWithdrawalSmoke(t *testing.T) {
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

	plan := solana.SPLWithdrawalPlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindSPLWithdrawal,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		SourceATA: srcATA.String(), DestinationATA: dstATA.String(),
		DestinationOwner: destOwner.String(), Mint: mint.String(), Amount: 42, Decimals: 6,
	}
	prepared, err := solana.PrepareSPLWithdrawal(plan)
	if err != nil {
		t.Fatalf("PrepareSPLWithdrawal: %v", err)
	}
	if prepared.InstructionCount < 2 {
		t.Fatalf("want create+transfer instructions, got %d", prepared.InstructionCount)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := solana.AssembleSPLWithdrawal(plan, []solana.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatalf("AssembleSPLWithdrawal: %v", err)
	}
	if err := solana.VerifySignedSPLWithdrawal(raw, plan); err != nil {
		t.Fatalf("VerifySignedSPLWithdrawal: %v", err)
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "p4-spl-advanced")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.p4_spl_advanced_withdrawal_smoke.v1", "package": "P4-SPL-advanced",
			"honesty": "localnet SPL withdrawal CreateIdempotent+TransferChecked; dest ATA need not pre-exist on-chain; NOT mainnet verified",
			"plan_kind": solana.PlanKindSPLWithdrawal, "schema_02": solana.SchemaNameSPLWithdrawal,
			"instruction_count": prepared.InstructionCount, "create_idempotent": true,
			"dest_ata_must_preexist": false, "fee_payer": feePayer.String(),
			"source_ata": srcATA.String(), "destination_ata": dstATA.String(),
			"mint": mint.String(), "amount": 42, "decimals": 6, "verified": true,
			"occupancy_kind": "solana.account",
			"distinct_from":  solana.PlanKindSPLTransfer,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "withdrawal-smoke-summary.json"), append(body, '\n'), 0o644)
	}
}

func TestP4SPLAdvancedWithdrawalNegatives(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	feePayer := gosolana.PublicKeyFromBytes(priv.Public().(ed25519.PublicKey))
	_, destPriv, _ := ed25519.GenerateKey(rand.Reader)
	destOwner := gosolana.PublicKeyFromBytes(destPriv.Public().(ed25519.PublicKey))
	mint := gosolana.NewWallet().PublicKey()
	srcATA, _, _ := gosolana.FindAssociatedTokenAddress(feePayer, mint)
	dstATA, _, _ := gosolana.FindAssociatedTokenAddress(destOwner, mint)
	blockhash := gosolana.HashFromBytes(make([]byte, 32))
	base := solana.SPLWithdrawalPlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindSPLWithdrawal,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		SourceATA: srcATA.String(), DestinationATA: dstATA.String(),
		DestinationOwner: destOwner.String(), Mint: mint.String(), Amount: 42, Decimals: 6,
	}
	results := []map[string]any{}

	// Offline Prepare still succeeds with derived dest ATA (no chain existence check).
	prepared, err := solana.PrepareSPLWithdrawal(base)
	if err != nil {
		t.Fatalf("base Prepare should succeed without on-chain dest ATA: %v", err)
	}
	results = append(results, map[string]any{
		"case": "no_dest_ata_onchain_still_prepare", "prepare_ok": true,
		"instruction_count": prepared.InstructionCount, "create_plus_transfer": prepared.InstructionCount >= 2,
	})

	bad := base
	bad.SourceATA = dstATA.String()
	if _, err := solana.PrepareSPLWithdrawal(bad); err == nil {
		t.Fatal("accepted wrong source ATA")
	} else {
		results = append(results, map[string]any{"case": "wrong_source_ata", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.DestinationATA = srcATA.String()
	if _, err := solana.PrepareSPLWithdrawal(bad); err == nil {
		t.Fatal("accepted wrong dest ATA")
	} else {
		results = append(results, map[string]any{"case": "wrong_dest_ata", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.PlanKind = solana.PlanKindSPLTransfer
	if _, err := solana.PrepareSPLWithdrawal(bad); err == nil {
		t.Fatal("accepted spl_transfer planKind on withdrawal")
	} else {
		results = append(results, map[string]any{"case": "plan_kind_confused_with_spl_transfer", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.Amount = 0
	if _, err := solana.PrepareSPLWithdrawal(bad); err == nil {
		t.Fatal("accepted zero amount")
	} else {
		results = append(results, map[string]any{"case": "zero_amount", "prepare_rejected": true, "error": err.Error()})
	}

	// Tamper: Assemble with wrong signature rejected via Verify
	okPrep, _ := solana.PrepareSPLWithdrawal(base)
	badSig := make([]byte, ed25519.SignatureSize)
	if _, err := solana.AssembleSPLWithdrawal(base, []solana.Signature{{InputID: okPrep.Inputs[0].InputID, Sig: badSig}}); err == nil {
		t.Fatal("accepted zero signature")
	} else {
		results = append(results, map[string]any{"case": "tampered_signature_rejected", "assemble_rejected": true, "error": err.Error()})
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "p4-spl-advanced")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.p4_spl_advanced_withdrawal_negative.v1", "package": "P4-SPL-advanced", "results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "withdrawal-negative.json"), append(body, '\n'), 0o644)
	}
}

func TestP4SPLAdvancedATACreateSmoke(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	feePayer := gosolana.PublicKeyFromBytes(priv.Public().(ed25519.PublicKey))
	_, ownerPriv, _ := ed25519.GenerateKey(rand.Reader)
	owner := gosolana.PublicKeyFromBytes(ownerPriv.Public().(ed25519.PublicKey))
	mint := gosolana.NewWallet().PublicKey()
	ata, _, err := gosolana.FindAssociatedTokenAddress(owner, mint)
	if err != nil {
		t.Fatal(err)
	}
	blockhash := gosolana.HashFromBytes(make([]byte, 32))
	plan := solana.ATACreatePlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindATACreate,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		Owner: owner.String(), Mint: mint.String(), ATA: ata.String(),
	}
	prepared, err := solana.PrepareATACreate(plan)
	if err != nil {
		t.Fatalf("PrepareATACreate: %v", err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := solana.AssembleATACreate(plan, []solana.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatalf("AssembleATACreate: %v", err)
	}
	if err := solana.VerifySignedATACreate(raw, plan); err != nil {
		t.Fatalf("VerifySignedATACreate: %v", err)
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "p4-spl-advanced")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.p4_spl_advanced_ata_create_smoke.v1", "package": "P4-SPL-advanced",
			"honesty": "localnet ATA CreateIdempotent; owner is derivation seed not signer; NOT mainnet verified",
			"plan_kind": solana.PlanKindATACreate, "schema_02": solana.SchemaNameATACreate,
			"fee_payer": feePayer.String(), "owner": owner.String(), "mint": mint.String(),
			"ata": ata.String(), "verified": true, "occupancy_kind": "solana.account",
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "ata-create-smoke.json"), append(body, '\n'), 0o644)
	}
}

func TestP4SPLAdvancedATACreateNegatives(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	feePayer := gosolana.PublicKeyFromBytes(priv.Public().(ed25519.PublicKey))
	_, ownerPriv, _ := ed25519.GenerateKey(rand.Reader)
	owner := gosolana.PublicKeyFromBytes(ownerPriv.Public().(ed25519.PublicKey))
	mint := gosolana.NewWallet().PublicKey()
	ata, _, _ := gosolana.FindAssociatedTokenAddress(owner, mint)
	blockhash := gosolana.HashFromBytes(make([]byte, 32))
	base := solana.ATACreatePlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindATACreate,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		Owner: owner.String(), Mint: mint.String(), ATA: ata.String(),
	}
	results := []map[string]any{}
	bad := base
	bad.ATA = feePayer.String()
	if _, err := solana.PrepareATACreate(bad); err == nil {
		t.Fatal("accepted wrong ATA")
	} else {
		results = append(results, map[string]any{"case": "wrong_ata", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.PlanKind = solana.PlanKindSPLTransfer
	if _, err := solana.PrepareATACreate(bad); err == nil {
		t.Fatal("accepted spl_transfer planKind")
	} else {
		results = append(results, map[string]any{"case": "plan_kind_confused", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.PlanKind = ""
	if _, err := solana.PrepareATACreate(bad); err == nil {
		t.Fatal("accepted empty planKind")
	} else {
		results = append(results, map[string]any{"case": "empty_plan_kind", "prepare_rejected": true, "error": err.Error()})
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "p4-spl-advanced")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.p4_spl_advanced_ata_create_negative.v1", "package": "P4-SPL-advanced", "results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "ata-create-negative.json"), append(body, '\n'), 0o644)
	}
}

func TestP4SPLAdvancedATACloseSmoke(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	feePayer := gosolana.PublicKeyFromBytes(priv.Public().(ed25519.PublicKey))
	mint := gosolana.NewWallet().PublicKey()
	ata, _, err := gosolana.FindAssociatedTokenAddress(feePayer, mint)
	if err != nil {
		t.Fatal(err)
	}
	destination := gosolana.NewWallet().PublicKey()
	blockhash := gosolana.HashFromBytes(make([]byte, 32))
	plan := solana.ATAClosePlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindATAClose,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		Owner: feePayer.String(), Destination: destination.String(),
		ATA: ata.String(), Mint: mint.String(),
	}
	prepared, err := solana.PrepareATAClose(plan)
	if err != nil {
		t.Fatalf("PrepareATAClose: %v", err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := solana.AssembleATAClose(plan, []solana.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatalf("AssembleATAClose: %v", err)
	}
	if err := solana.VerifySignedATAClose(raw, plan); err != nil {
		t.Fatalf("VerifySignedATAClose: %v", err)
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "p4-spl-advanced")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.p4_spl_advanced_ata_close_smoke.v1", "package": "P4-SPL-advanced",
			"honesty": "localnet ATA CloseAccount; fee_payer==owner; NOT mainnet verified",
			"plan_kind": solana.PlanKindATAClose, "schema_02": solana.SchemaNameATAClose,
			"fee_payer": feePayer.String(), "destination": destination.String(),
			"ata": ata.String(), "mint": mint.String(), "verified": true, "occupancy_kind": "solana.account",
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "ata-close-smoke.json"), append(body, '\n'), 0o644)
	}
}

func TestP4SPLAdvancedATACloseNegatives(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	feePayer := gosolana.PublicKeyFromBytes(priv.Public().(ed25519.PublicKey))
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	other := gosolana.PublicKeyFromBytes(otherPriv.Public().(ed25519.PublicKey))
	mint := gosolana.NewWallet().PublicKey()
	ata, _, _ := gosolana.FindAssociatedTokenAddress(feePayer, mint)
	destination := gosolana.NewWallet().PublicKey()
	blockhash := gosolana.HashFromBytes(make([]byte, 32))
	base := solana.ATAClosePlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindATAClose,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		Owner: feePayer.String(), Destination: destination.String(),
		ATA: ata.String(), Mint: mint.String(),
	}
	results := []map[string]any{}
	bad := base
	bad.Owner = other.String()
	if _, err := solana.PrepareATAClose(bad); err == nil {
		t.Fatal("accepted fee_payer != owner")
	} else {
		results = append(results, map[string]any{"case": "fee_payer_ne_owner", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	wrongATA, _, _ := gosolana.FindAssociatedTokenAddress(other, mint)
	bad.ATA = wrongATA.String()
	if _, err := solana.PrepareATAClose(bad); err == nil {
		t.Fatal("accepted wrong ATA")
	} else {
		results = append(results, map[string]any{"case": "wrong_ata", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.PlanKind = solana.PlanKindATACreate
	if _, err := solana.PrepareATAClose(bad); err == nil {
		t.Fatal("accepted ata_create planKind")
	} else {
		results = append(results, map[string]any{"case": "plan_kind_confused", "prepare_rejected": true, "error": err.Error()})
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "p4-spl-advanced")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.p4_spl_advanced_ata_close_negative.v1", "package": "P4-SPL-advanced", "results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "ata-close-negative.json"), append(body, '\n'), 0o644)
	}
}

func TestP4CSPLStillDistinct(t *testing.T) {
	// Regression: existing spl_transfer must reject withdrawal planKind.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	feePayer := gosolana.PublicKeyFromBytes(priv.Public().(ed25519.PublicKey))
	_, destPriv, _ := ed25519.GenerateKey(rand.Reader)
	destOwner := gosolana.PublicKeyFromBytes(destPriv.Public().(ed25519.PublicKey))
	mint := gosolana.NewWallet().PublicKey()
	srcATA, _, _ := gosolana.FindAssociatedTokenAddress(feePayer, mint)
	dstATA, _, _ := gosolana.FindAssociatedTokenAddress(destOwner, mint)
	blockhash := gosolana.HashFromBytes(make([]byte, 32))
	plan := solana.SPLTransferPlan{
		Network: solana.NetworkLocalnet, PlanKind: solana.PlanKindSPLWithdrawal,
		RecentBlockhash: blockhash.String(), FeePayerPubKey: feePayer.String(),
		SourceATA: srcATA.String(), DestinationATA: dstATA.String(),
		DestinationOwner: destOwner.String(), Mint: mint.String(), Amount: 1,
	}
	if _, err := solana.PrepareSPL(plan); err == nil {
		t.Fatal("PrepareSPL must reject spl_withdrawal planKind")
	}
}
