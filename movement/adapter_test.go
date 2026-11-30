package movement_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/movement"
)

func TestPrepareAssembleVerifySingleKey(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	from, err := movement.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	plan := movement.TransferPlan{
		Network:                 movement.NetworkTestnet,
		ChainID:                 "250",
		SequenceNumber:          "7",
		FromAddress:             from,
		ToAddress:               "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount:                  "1000",
		MaxGasAmount:            "2000",
		GasUnitPrice:            "100",
		ExpirationTimestampSecs: "2000000000",
		SigningPubKeyHex:        hex.EncodeToString(pub),
	}
	prepared, err := movement.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := movement.Assemble(plan, []movement.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := movement.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestRejectsAptosNetwork(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	from, _ := movement.AddressFromPubKey(pub)
	plan := movement.TransferPlan{
		Network: "aptos-testnet", ChainID: "250", SequenceNumber: "0",
		FromAddress: from, ToAddress: "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount: "1", MaxGasAmount: "1", GasUnitPrice: "1", ExpirationTimestampSecs: "2000000000",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	if _, err := movement.Prepare(plan); err == nil {
		t.Fatal("movement must reject aptos network tag")
	}
}
