package sui_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	sdksui "github.com/moatsign/moatsign-mpc-sdk/sui"
)

// Independent Mysten SDK transaction-building fixtures anchor BCS bytes and intent signing.
const (
	vectorTxBytesHex = "0000020008e803000000000000002000000000000000000000000000000000000000000000000000000000000000aa02020001010000010103000000000101007573c697fa68450f04fa0dee2d39dcdc8a5ccf5db547f3e47638a6f8eeeec11001111111111111111111111111111111111111111111111111111111111111111107000000000000002022222222222222222222222222222222222222222222222222222222222222227573c697fa68450f04fa0dee2d39dcdc8a5ccf5db547f3e47638a6f8eeeec110e80300000000000080841e000000000000"
	vectorDigestHex  = "9c906c83d13da8a49a9003680be7e304634fd2a009839e3265de9114af985ea7"
	vectorSigHex     = "7f4026b7b009e497c90878bea13f29b9d11b4dcea8433fdceb3c47f4f7c0fb064343257782c230b0f17de50a990e4fd8457586d05626cc97361b69bab6474d0b"
)

func testPrivPlan(t *testing.T) (seed []byte, plan sdksui.TransferPlan) {
	t.Helper()
	seed = make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	sender, err := sdksui.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	plan = sdksui.TransferPlan{
		Network:          sdksui.NetworkTestnet,
		Sender:           sender,
		Recipient:        "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount:           "1000",
		GasBudget:        "2000000",
		GasPrice:         "1000",
		GasObjectID:      "0x1111111111111111111111111111111111111111111111111111111111111111",
		GasVersion:       "7",
		GasDigest:        "2222222222222222222222222222222222222222222222222222222222222222",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	return seed, plan
}

func TestEncodeTransactionDataMatchesMystenVector(t *testing.T) {
	_, plan := testPrivPlan(t)
	got, err := sdksui.EncodeTransactionDataBCS(plan)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(vectorTxBytesHex)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != hex.EncodeToString(want) {
		t.Fatalf("bcs=\n%s\nwant\n%s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

func TestPrepareAssembleVerifyMatchesMystenVector(t *testing.T) {
	seed, plan := testPrivPlan(t)
	prepared, err := sdksui.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.IntentDigestHex != vectorDigestHex {
		t.Fatalf("digest=%s want %s", prepared.IntentDigestHex, vectorDigestHex)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	if hex.EncodeToString(sig) != vectorSigHex {
		t.Fatalf("sig=%s want %s", hex.EncodeToString(sig), vectorSigHex)
	}
	if !ed25519.Verify(priv.Public().(ed25519.PublicKey), prepared.Inputs[0].Payload, sig) {
		t.Fatal("independent ed25519 verify failed")
	}
	raw, err := sdksui.Assemble(plan, []sdksui.Signature{{InputID: sdksui.NativeInputID, Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := sdksui.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestStaleGasVersionRejectsAssemble(t *testing.T) {
	seed, plan := testPrivPlan(t)
	prepared, err := sdksui.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)

	bad := plan
	bad.GasVersion = "8"
	if _, err := sdksui.Assemble(bad, []sdksui.Signature{{InputID: sdksui.NativeInputID, Sig: sig}}); err == nil {
		t.Fatal("stale gas version must reject Assemble with original signature")
	}
}

func TestWrongRecipientRejectsAssemble(t *testing.T) {
	seed, plan := testPrivPlan(t)
	prepared, err := sdksui.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)

	bad := plan
	bad.Recipient = "0x00000000000000000000000000000000000000000000000000000000000000bb"
	if _, err := sdksui.Assemble(bad, []sdksui.Signature{{InputID: sdksui.NativeInputID, Sig: sig}}); err == nil {
		t.Fatal("wrong recipient must reject Assemble with original signature")
	}
}

func TestLocalnetNetworkAccepted(t *testing.T) {
	_, plan := testPrivPlan(t)
	plan.Network = sdksui.NetworkLocalnet
	if err := sdksui.ValidatePlan(plan); err != nil {
		t.Fatal(err)
	}
	if _, err := sdksui.Prepare(plan); err != nil {
		t.Fatal(err)
	}
}
