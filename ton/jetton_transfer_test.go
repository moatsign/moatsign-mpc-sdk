package ton_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	sdkton "github.com/moatsign/moatsign-mpc-sdk/ton"
)

func TestJettonTransferPrepareAssembleVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID := sdkton.NetworkGlobalIDTestnet
	from, err := sdkton.AddressFromPubKey(pub, netID)
	if err != nil {
		t.Fatal(err)
	}
	plan := sdkton.JettonTransferPlan{
		Schema: sdkton.JettonPlanSchemaName, SchemaVersion: sdkton.JettonPlanSchemaVersion,
		NetworkGlobalID: netID, FromAddress: from,
		JettonMaster: "0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		JettonWallet: "0:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ToAddress:    "0:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		AmountAtomic: "1000", ForwardTonAmountNano: "1", AmountNanoTON: 50_000_000,
		Seqno: 1, ValidUntil: 2_000_000_000, SendMode: sdkton.DefaultSendMode,
		IncludeStateInit: false, SigningPubKeyHex: hex.EncodeToString(pub),
	}
	prepared, err := sdkton.PrepareJetton(plan)
	if err != nil {
		t.Fatalf("PrepareJetton: %v", err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	boc, err := sdkton.AssembleJetton(plan, []sdkton.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("AssembleJetton: %v", err)
	}
	if err := sdkton.VerifySignedJetton(boc, plan); err != nil {
		t.Fatalf("VerifySignedJetton: %v", err)
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "ton-jetton")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.ton_jetton.smoke.v1", "package": "ton-jetton",
			"honesty":     "local/testnet-label Jetton TEP-74 transfer; NOT mainnet verified",
			"plan_schema": sdkton.JettonPlanSchemaName, "opcode": "0x0f8a7ea5",
			"from": from, "jetton_wallet": plan.JettonWallet, "to": plan.ToAddress,
			"amount_atomic": plan.AmountAtomic, "verified": true, "occupancy_kind": "ton.account",
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "jetton-smoke-summary.json"), append(body, '\n'), 0o644)
	}
}

func TestJettonTransferNegatives(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	from, _ := sdkton.AddressFromPubKey(pub, sdkton.NetworkGlobalIDTestnet)
	base := sdkton.JettonTransferPlan{
		Schema: sdkton.JettonPlanSchemaName, SchemaVersion: sdkton.JettonPlanSchemaVersion,
		NetworkGlobalID: sdkton.NetworkGlobalIDTestnet, FromAddress: from,
		JettonMaster: "0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		JettonWallet: "0:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ToAddress:    "0:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		AmountAtomic: "1000", ForwardTonAmountNano: "1", AmountNanoTON: 50_000_000,
		Seqno: 1, ValidUntil: 2_000_000_000, SendMode: sdkton.DefaultSendMode,
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	results := []map[string]any{}
	bad := base
	bad.ForwardTonAmountNano = "0"
	if _, err := sdkton.PrepareJetton(bad); err == nil {
		t.Fatal("accepted zero forward")
	} else {
		results = append(results, map[string]any{"case": "zero_forward", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.AmountAtomic = "0"
	if _, err := sdkton.PrepareJetton(bad); err == nil {
		t.Fatal("accepted zero amount")
	} else {
		results = append(results, map[string]any{"case": "zero_amount", "prepare_rejected": true, "error": err.Error()})
	}
	bad = base
	bad.Schema = "ton_transfer_v1"
	if _, err := sdkton.PrepareJetton(bad); err == nil {
		t.Fatal("accepted native schema spoof")
	} else {
		results = append(results, map[string]any{"case": "native_schema_spoof", "prepare_rejected": true, "error": err.Error()})
	}
	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "ton-jetton")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{"schema": "moatsign.ton_jetton.negative.v1", "package": "ton-jetton", "results": results}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "jetton-negative.json"), append(body, '\n'), 0o644)
	}
}
