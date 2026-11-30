package ton_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	sdkton "github.com/moatsign/moatsign-mpc-sdk/ton"
)

func TestPrepareAssembleVerifySingleKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID := sdkton.NetworkGlobalIDTestnet
	from, err := sdkton.AddressFromPubKey(pub, netID)
	if err != nil {
		t.Fatal(err)
	}
	to := "0:1111111111111111111111111111111111111111111111111111111111111111"
	plan := sdkton.TransferPlan{
		NetworkGlobalID:  netID,
		FromAddress:      from,
		ToAddress:        to,
		AmountNanoTON:    100_000_000, // 0.1 TON
		Seqno:            0,
		ValidUntil:       2_000_000_000,
		SendMode:         sdkton.DefaultSendMode,
		Bounce:           false,
		Comment:          "smoke-test-memo",
		IncludeStateInit: true,
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	prepared, err := sdkton.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 1 || len(prepared.Inputs[0].Payload) != 32 {
		t.Fatalf("payload: %+v", prepared.Inputs)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	boc, err := sdkton.Assemble(plan, []sdkton.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if len(boc) == 0 {
		t.Fatal("empty boc")
	}
	if err := sdkton.VerifySigned(boc, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestPrepareRejectsPubKeyMismatch(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	from, err := sdkton.AddressFromPubKey(pub, sdkton.NetworkGlobalIDTestnet)
	if err != nil {
		t.Fatal(err)
	}
	plan := sdkton.TransferPlan{
		NetworkGlobalID:  sdkton.NetworkGlobalIDTestnet,
		FromAddress:      from,
		ToAddress:        "0:2222222222222222222222222222222222222222222222222222222222222222",
		AmountNanoTON:    1,
		Seqno:            0,
		ValidUntil:       2_000_000_000,
		SendMode:         sdkton.DefaultSendMode,
		Comment:          "smoke-test-memo",
		IncludeStateInit: true,
		SigningPubKeyHex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	if _, err := sdkton.Prepare(plan); err == nil {
		t.Fatal("expected pubkey mismatch")
	}
}
