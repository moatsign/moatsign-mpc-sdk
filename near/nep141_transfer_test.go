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

func TestNEP141TransferPrepareAssembleVerify(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	signer, err := near.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	receiver := "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	plan := near.FTTransferPlan{
		Network: near.NetworkLocal, Schema: near.FTPlanSchemaName, SchemaVersion: near.FTPlanSchemaVersion,
		SignerID: signer, FTContract: "usdt.local", ReceiverID: receiver,
		PublicKey: "ed25519:" + near.EncodeBase58(pub),
		Nonce:     "1", BlockHash: near.EncodeBase58(make([]byte, 32)),
		Amount: "1000", Gas: near.DefaultFTTransferGas, AttachedDeposit: near.FTAttachedDepositYocto,
	}
	prepared, err := near.PrepareFT(plan)
	if err != nil {
		t.Fatalf("PrepareFT: %v", err)
	}
	if prepared.ReceiverID != receiver {
		t.Fatalf("receiver %s", prepared.ReceiverID)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := near.AssembleFT(plan, []near.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatalf("AssembleFT: %v", err)
	}
	if err := near.VerifySignedFT(raw, plan); err != nil {
		t.Fatalf("VerifySignedFT: %v", err)
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "near-nep141")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.near_nep141.smoke.v1", "package": "near-nep141",
			"honesty":     "local_verify_only NEP-141 ft_transfer; NOT mainnet verified",
			"plan_schema": near.FTPlanSchemaName, "method": "ft_transfer",
			"signer_id": signer, "ft_contract": plan.FTContract, "receiver_id": receiver,
			"amount": plan.Amount, "digest_hex": prepared.DigestHex, "verified": true,
			"occupancy_kind": "near.access_key",
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "nep141-smoke-summary.json"), append(body, '\n'), 0o644)
	}
}

func TestNEP141TransferNegatives(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	signer, _ := near.AddressFromPubKey(pub)
	receiver := "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	base := near.FTTransferPlan{
		Network: near.NetworkLocal, Schema: near.FTPlanSchemaName, SchemaVersion: near.FTPlanSchemaVersion,
		SignerID: signer, FTContract: "usdt.local", ReceiverID: receiver,
		PublicKey: "ed25519:" + near.EncodeBase58(pub),
		Nonce:     "1", BlockHash: near.EncodeBase58(make([]byte, 32)),
		Amount: "1000", Gas: near.DefaultFTTransferGas, AttachedDeposit: near.FTAttachedDepositYocto,
	}
	results := []map[string]any{}
	bad := base
	bad.AttachedDeposit = "0"
	if _, err := near.PrepareFT(bad); err == nil {
		t.Fatal("accepted bad deposit")
	} else {
		results = append(results, map[string]any{"case": "bad_deposit", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.Amount = "0"
	if _, err := near.PrepareFT(bad); err == nil {
		t.Fatal("accepted zero amount")
	} else {
		results = append(results, map[string]any{"case": "zero_amount", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.Schema = near.PlanSchemaName
	if _, err := near.PrepareFT(bad); err == nil {
		t.Fatal("accepted native schema as FT")
	} else {
		results = append(results, map[string]any{"case": "native_schema_spoof", "prepare_rejected": true, "error": err.Error()})
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "near-nep141")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{"schema": "moatsign.near_nep141.negative.v1", "package": "near-nep141", "results": results}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "nep141-negative.json"), append(body, '\n'), 0o644)
	}
}
