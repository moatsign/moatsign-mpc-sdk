package cardano_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/cardano"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarusmpc"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

const cip0003EntropyHex = "46e62370a138a182a498b8e2885bc032379ddf38"

func TestCardanoPlanSignOccupancyBroadcast(t *testing.T) {
	ent, err := hex.DecodeString(cip0003EntropyHex)
	if err != nil {
		t.Fatal(err)
	}
	root, err := icarus.MasterFromEntropy(ent, nil)
	if err != nil {
		t.Fatal(err)
	}
	mat, err := icarusmpc.ImportPathBFromIcarusRoot(root, 0, 2, 3)
	if err != nil {
		t.Fatal(err)
	}

	pay0, err := icarusmpc.SoftDeriveFromDescriptor(mat.Descriptor, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	change, err := icarusmpc.SoftDeriveFromDescriptor(mat.Descriptor, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	recv, err := icarusmpc.SoftDeriveFromDescriptor(mat.Descriptor, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if change.Address == recv.Address || pay0.Address == recv.Address {
		t.Fatal("addresses must differ")
	}

	const (
		minFeeA = 44
		minFeeB = 155381
		input   = 5_000_000
		target  = 1_000_000
	)
	txHash0 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	base := cardano.TypedPlanV1{
		Schema: cardano.PlanSchemaName, SchemaVersion: cardano.PlanSchemaVersion,
		NetworkID: "0", ProtocolMagic: "1",
		Inputs: []cardano.PlanInputV1{{
			TxHash: txHash0, OutputIndex: "0", ValueLovelace: strconv.Itoa(input),
		}},
		RecipientAddress: recv.Address, ChangeAddress: change.Address,
		MinLovelace: "500000", TTL: "100000",
		MinFeeA: strconv.Itoa(minFeeA), MinFeeB: strconv.Itoa(minFeeB),
		SigningPubKey: pay0.PubHex, SpendingAddress: pay0.Address,
		DerivationPath: pay0.Path,
	}
	plan0, err := cardano.ConvergeFeePlan(base, input, target, 300)
	if err != nil {
		t.Fatal(err)
	}

	// Role 0 threshold sign
	parties := mat.Parties[:mat.Threshold]
	prep0, err := cardano.Prepare(plan0)
	if err != nil {
		t.Fatal(err)
	}
	sr0, err := icarusmpc.SignDerived(mat, 0, 0, prep0.BodyHash, parties, icarusmpc.NewLabSecurity)
	if err != nil {
		t.Fatal(err)
	}
	if sr0.Verify != "pass" {
		t.Fatal(sr0)
	}
	sig0, _ := hex.DecodeString(sr0.SignatureHex)
	if err := cardano.VerifySignature(plan0, sig0); err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(prep0.SigningPub, prep0.BodyHash, sig0) {
		t.Fatal("ed25519.Verify role0 failed")
	}
	signed0, err := cardano.Assemble(plan0, prep0.SigningPub, sig0)
	if err != nil {
		t.Fatal(err)
	}
	if err := cardano.VerifyAssembled(plan0, prep0.SigningPub, sig0, signed0.TxCBOR); err != nil {
		t.Fatal(err)
	}

	// Role 1 spending path smoke (different UTXO)
	pay1 := change // role1/0
	base1 := base
	base1.Inputs = []cardano.PlanInputV1{{
		TxHash:      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		OutputIndex: "1", ValueLovelace: strconv.Itoa(input),
	}}
	base1.SigningPubKey = pay1.PubHex
	base1.SpendingAddress = pay1.Address
	base1.DerivationPath = pay1.Path
	base1.ChangeAddress = pay0.Address // change back to external
	plan1, err := cardano.ConvergeFeePlan(base1, input, target, 300)
	if err != nil {
		t.Fatal(err)
	}
	prep1, err := cardano.Prepare(plan1)
	if err != nil {
		t.Fatal(err)
	}
	sr1, err := icarusmpc.SignDerived(mat, 1, 0, prep1.BodyHash, parties, icarusmpc.NewLabSecurity)
	if err != nil {
		t.Fatal(err)
	}
	sig1, _ := hex.DecodeString(sr1.SignatureHex)
	if err := cardano.VerifySignature(plan1, sig1); err != nil {
		t.Fatal(err)
	}

	// Occupancy: parallel different outpoints OK; overlap reject
	keys0, err := cardano.OccupancyKeysFromPlan(plan0)
	if err != nil {
		t.Fatal(err)
	}
	keys1, err := cardano.OccupancyKeysFromPlan(plan1)
	if err != nil {
		t.Fatal(err)
	}
	if overlap := cardano.DetectOccupancyOverlap(keys0, keys1); overlap != "" {
		t.Fatalf("unexpected overlap %s", overlap)
	}
	overlapPlan := plan0
	overlapPlan.Inputs = append([]cardano.PlanInputV1{}, plan0.Inputs...)
	// second plan shares same outpoint as plan0
	overlapKeys, _ := cardano.OccupancyKeysFromPlan(overlapPlan)
	hit := cardano.DetectOccupancyOverlap(keys0, overlapKeys)
	if hit == "" {
		t.Fatal("expected occupancy overlap negative sample")
	}

	// chainplan adapter
	a, err := chainplan.Lookup("cardano")
	if err != nil {
		t.Fatal(err)
	}
	body0, err := cardano.MarshalPlan(plan0)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Recognize(body0) {
		t.Fatal("Recognize failed")
	}
	inputs, err := a.Prepare(body0)
	if err != nil || len(inputs) != 1 {
		t.Fatalf("Prepare: %v %#v", err, inputs)
	}
	raw, err := a.Assemble(body0, []chainplan.Signature{{InputID: inputs[0].InputID, Sig: sig0}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifySigned(raw, body0); err != nil {
		t.Fatal(err)
	}
	if err := a.BindNetwork("preprod", "", body0); err != nil {
		t.Fatal(err)
	}
	if err := a.BindNetwork("mainnet", "", body0); err == nil {
		t.Fatal("expected BindNetwork reject mainnet vs preprod plan")
	}
	occs, err := a.OccupancyKeys(body0)
	if err != nil || len(occs) != 1 {
		t.Fatalf("OccupancyKeys: %v %#v", err, occs)
	}
	if occs[0].Kind != chainplan.OccupancyCardanoOutpoint {
		t.Fatal(occs[0].Kind)
	}
	body1, _ := cardano.MarshalPlan(plan1)
	occs1, _ := a.OccupancyKeys(body1)
	enc0, _ := chainplan.EncodeOccupancyKeys(occs)
	enc1, _ := chainplan.EncodeOccupancyKeys(occs1)
	if string(enc0[0]) == string(enc1[0]) {
		t.Fatal("different outpoints must yield different occupancy keys")
	}

	// below_threshold
	okBT, detail, err := icarusmpc.SignDerivedBelowThreshold(mat, 0, 0, prep0.BodyHash)
	if err != nil || !okBT {
		t.Fatalf("below_threshold: ok=%v detail=%s err=%v", okBT, detail, err)
	}

	// local-sim broadcast
	receipt, err := (cardano.LocalSimSubmitter{Network: "preprod"}).SubmitAccepted(signed0)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.TxID == "" || receipt.Source != cardano.BroadcastSourceLocalSim {
		t.Fatalf("receipt=%+v", receipt)
	}

	// Write evidence if MOATSIGN_CARDANO_PLAN_EVIDENCE_DIR set
	if dir := os.Getenv("MOATSIGN_CARDANO_PLAN_EVIDENCE_DIR"); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		signSummary := map[string]any{
			"package": "cardano-plan",
			"engine":  icarusmpc.EngineID,
			"paths": []map[string]any{
				{"role": 0, "index": 0, "path": sr0.Path, "pub": sr0.ChildPubHex, "verify": "pass"},
				{"role": 1, "index": 0, "path": sr1.Path, "pub": sr1.ChildPubHex, "verify": "pass"},
			},
			"verify":  "pass",
			"honesty": sr0.Honesty,
		}
		writeJSON(t, filepath.Join(dir, "sign-smoke-summary.json"), signSummary)
		writeJSON(t, filepath.Join(dir, "broadcast-receipt.json"), receipt)
		writeJSON(t, filepath.Join(dir, "occupancy-overlap.json"), map[string]any{
			"overlap_key": hit,
			"plan_a_keys": keys0,
			"plan_b_keys": overlapKeys,
			"result":      "rejected",
			"note":        "same outpoint cannot be claimed in parallel",
		})
		writeJSON(t, filepath.Join(dir, "below-threshold-sample.json"), map[string]any{
			"threshold": mat.Threshold,
			"signers":   1,
			"ok":        true,
			"detail":    detail,
			"note":      "fewer than t parties cannot produce verifiable signature",
		})
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCardanoOccupancyKeyFormat(t *testing.T) {
	k, err := cardano.OccupancyKey("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(k, "cardano.outpoint=") {
		t.Fatal(k)
	}
}
