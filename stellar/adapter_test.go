package stellar_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	sdks "github.com/moatsign/moatsign-mpc-sdk/stellar"
)

func testPlan(t *testing.T) (ed25519.PrivateKey, sdks.TransferPlan) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 3)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	src, err := sdks.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	dstSeed := make([]byte, ed25519.SeedSize)
	for i := range dstSeed {
		dstSeed[i] = byte(i + 9)
	}
	dstPub := ed25519.NewKeyFromSeed(dstSeed).Public().(ed25519.PublicKey)
	dst, err := sdks.AddressFromPubKey(dstPub)
	if err != nil {
		t.Fatal(err)
	}
	plan := sdks.TransferPlan{
		Network:          sdks.NetworkTestnet,
		SourceAccount:    src,
		Destination:      dst,
		AmountStroops:    "10000000",
		FeeStroops:       "100",
		Sequence:         "42",
		MaxTime:          "2000000000",
		MemoType:         sdks.MemoTypeID,
		MemoID:           "9001",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	return priv, plan
}

func TestPrepareAssembleVerifySingleKey(t *testing.T) {
	priv, plan := testPlan(t)
	prepared, err := sdks.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 1 || len(prepared.Inputs[0].Payload) != 32 {
		t.Fatalf("payload: %+v", prepared.Inputs)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := sdks.Assemble(plan, []sdks.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := sdks.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestPrepareRejectsMissingMemoID(t *testing.T) {
	_, plan := testPlan(t)
	plan.MemoID = ""
	if _, err := sdks.Prepare(plan); err == nil {
		t.Fatal("expected missing memoId rejection")
	}
	plan.MemoType = "none"
	if _, err := sdks.Prepare(plan); err == nil {
		t.Fatal("expected memoType id requirement")
	}
}