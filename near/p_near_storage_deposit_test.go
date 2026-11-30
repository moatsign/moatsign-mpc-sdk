package near_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/near"
)

func TestNearStorageDepositPrepareAssembleVerify(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	signer, err := near.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	plan := near.StorageDepositPlan{
		Network: near.NetworkLocal, Schema: near.StorageDepositPlanSchemaName, SchemaVersion: near.StorageDepositPlanSchemaVersion,
		PlanKind: near.PlanKindStorageDeposit,
		SignerID: signer, FTContract: "usdt.local",
		PublicKey: "ed25519:" + near.EncodeBase58(pub),
		Nonce: "7", BlockHash: near.EncodeBase58(make([]byte, 32)),
		Gas: near.DefaultStorageDepositGas,
		AttachedDeposit: "1250000000000000000000",
		RegistrationOnly: true,
	}
	prepared, err := near.PrepareStorageDeposit(plan)
	if err != nil {
		t.Fatalf("PrepareStorageDeposit: %v", err)
	}
	if prepared.ReceiverID != signer {
		t.Fatalf("effective account want signer %s got %s", signer, prepared.ReceiverID)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := near.AssembleStorageDeposit(plan, []near.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatalf("AssembleStorageDeposit: %v", err)
	}
	if err := near.VerifySignedStorageDeposit(raw, plan); err != nil {
		t.Fatalf("VerifySignedStorageDeposit: %v", err)
	}
	occ := near.OccupancyIdentityStorageDeposit(plan.SignerID, plan.FTContract, plan.PublicKey, plan.Nonce)
	if occ == "" || !containsAll(occ, signer, "usdt.local", "storage_deposit") {
		t.Fatalf("occupancy identity %q", occ)
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "near-storage-deposit-v1")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.near_storage_deposit_v1.smoke.v1", "package": "NEAR-storage-deposit-v1",
			"honesty": "local_verify_only NEP-145 storage_deposit; NOT mainnet verified; NOT funds claim",
			"plan_schema": near.StorageDepositPlanSchemaName, "planKind": near.PlanKindStorageDeposit,
			"method": near.MethodStorageDeposit,
			"signer_id": signer, "ft_contract": plan.FTContract, "account_id": "",
			"attached_deposit": plan.AttachedDeposit, "gas": plan.Gas,
			"digest_hex": prepared.DigestHex, "verified": true,
			"occupancy_kind": "near.access_key",
			"occupancy_identity": occ,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "storage-deposit-smoke.json"), append(body, '\n'), 0o644)
	}
}

func TestNearStorageDepositNegatives(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	signer, _ := near.AddressFromPubKey(pub)
	base := near.StorageDepositPlan{
		Network: near.NetworkLocal, Schema: near.StorageDepositPlanSchemaName, SchemaVersion: near.StorageDepositPlanSchemaVersion,
		PlanKind: near.PlanKindStorageDeposit,
		SignerID: signer, FTContract: "usdt.local",
		PublicKey: "ed25519:" + near.EncodeBase58(pub),
		Nonce: "1", BlockHash: near.EncodeBase58(make([]byte, 32)),
		Gas: near.DefaultStorageDepositGas, AttachedDeposit: "1250000000000000000000",
	}
	results := []map[string]any{}

	bad := base
	bad.AttachedDeposit = ""
	if _, err := near.PrepareStorageDeposit(bad); err == nil {
		t.Fatal("accepted missing attached_deposit")
	} else {
		results = append(results, map[string]any{"case": "missing_deposit", "prepare_rejected": true, "error": err.Error()})
	}

	bad = base
	bad.Schema = near.FTPlanSchemaName
	if _, err := near.PrepareStorageDeposit(bad); err == nil {
		t.Fatal("accepted ft_transfer schema as storage_deposit")
	} else {
		results = append(results, map[string]any{"case": "ft_schema_spoof", "prepare_rejected": true, "error": err.Error()})
	}

	bad = base
	bad.Schema = near.PlanSchemaName
	bad.PlanKind = ""
	if _, err := near.PrepareStorageDeposit(bad); err == nil {
		t.Fatal("accepted native schema as storage_deposit")
	} else {
		results = append(results, map[string]any{"case": "native_schema_spoof", "prepare_rejected": true, "error": err.Error()})
	}

	// Digests must differ from an ft_transfer with same signer/nonce/contract.
	receiver := "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	ft := near.FTTransferPlan{
		Network: near.NetworkLocal, Schema: near.FTPlanSchemaName, SchemaVersion: near.FTPlanSchemaVersion,
		SignerID: signer, FTContract: "usdt.local", ReceiverID: receiver,
		PublicKey: base.PublicKey, Nonce: base.Nonce, BlockHash: base.BlockHash,
		Amount: "1000", Gas: near.DefaultFTTransferGas, AttachedDeposit: near.FTAttachedDepositYocto,
	}
	prepFT, err := near.PrepareFT(ft)
	if err != nil {
		t.Fatalf("PrepareFT: %v", err)
	}
	prepSD, err := near.PrepareStorageDeposit(base)
	if err != nil {
		t.Fatalf("PrepareStorageDeposit: %v", err)
	}
	if prepFT.DigestHex == prepSD.DigestHex {
		t.Fatal("ft_transfer and storage_deposit digests must differ")
	}
	results = append(results, map[string]any{
		"case": "digest_diff_vs_ft_transfer", "ft_digest": prepFT.DigestHex, "storage_digest": prepSD.DigestHex, "pass": true,
	})

	// Occupancy distinct from FT/native access_key#nonce form.
	ftOcc := signer + "#access_key:" + base.PublicKey + "#nonce:" + base.Nonce
	sdOcc := near.OccupancyIdentityStorageDeposit(signer, "usdt.local", base.PublicKey, base.Nonce)
	if ftOcc == sdOcc {
		t.Fatal("storage occupancy must differ from ft/native")
	}
	results = append(results, map[string]any{
		"case": "occupancy_distinct", "ft_or_native": ftOcc, "storage_deposit": sdOcc, "pass": true,
	})

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "near-storage-deposit-v1")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.near_storage_deposit_v1.negative.v1", "package": "NEAR-storage-deposit-v1",
			"honesty": "local_verify_only; NOT mainnet", "results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "storage-deposit-negative.json"), append(body, '\n'), 0o644)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if p == "" {
			continue
		}
		found := false
		for i := 0; i+len(p) <= len(s); i++ {
			if s[i:i+len(p)] == p {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
