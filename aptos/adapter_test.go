package aptos_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/aptos"
)

func testPlan(t *testing.T) (ed25519.PrivateKey, aptos.TransferPlan) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	from, err := aptos.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	plan := aptos.TransferPlan{
		Network:                 aptos.NetworkTestnet,
		ChainID:                 "2",
		SequenceNumber:          "7",
		FromAddress:             from,
		ToAddress:               "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount:                  "1000",
		MaxGasAmount:            "2000",
		GasUnitPrice:            "100",
		ExpirationTimestampSecs: "2000000000",
		SigningPubKeyHex:        hex.EncodeToString(pub),
	}
	return priv, plan
}

func TestPrepareAssembleVerifySingleKey(t *testing.T) {
	priv, plan := testPlan(t)
	prepared, err := aptos.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := aptos.Assemble(plan, []aptos.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := aptos.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestWrongNetworkRejected(t *testing.T) {
	_, plan := testPlan(t)
	plan.Network = "movement-testnet"
	if _, err := aptos.Prepare(plan); err == nil {
		t.Fatal("aptos Prepare must reject movement network")
	}
}

func TestWrongChainIDRejected(t *testing.T) {
	_, plan := testPlan(t)
	plan.ChainID = "250"
	if _, err := aptos.Prepare(plan); err == nil {
		t.Fatal("aptos Prepare must reject movement chain id")
	}
}
