package xrp_test

import (
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/xrp"
)

func TestClassicAddressFromGenerator(t *testing.T) {
	// secp256k1 generator G compressed.
	pub, _ := hex.DecodeString("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
	addr, err := xrp.ClassicAddressFromCompressedPubkey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if addr[0] != 'r' {
		t.Fatalf("address %s", addr)
	}
	id, err := xrp.DecodeClassicAccountID(addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 20 {
		t.Fatalf("account id len %d", len(id))
	}
}

func TestPrepareAssembleVerifyPayment(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().SerializeCompressed()
	account, err := xrp.ClassicAddressFromCompressedPubkey(pub)
	if err != nil {
		t.Fatal(err)
	}
	destPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	dest, err := xrp.ClassicAddressFromCompressedPubkey(destPriv.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	tag := uint32(42)
	plan := xrp.PaymentPlan{
		Network:            xrp.NetworkStandalone,
		Account:            account,
		Destination:        dest,
		AmountDrops:        1_000_000,
		FeeDrops:           12,
		Sequence:           1,
		LastLedgerSequence: 100,
		DestinationTag:     &tag,
		SigningPubKeyHex:   hex.EncodeToString(pub),
		Path:               "0/0",
	}
	prepared, err := xrp.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.Inputs) != 1 || len(prepared.Inputs[0].Payload) != 32 {
		t.Fatalf("prepared %#v", prepared)
	}
	sig := ecdsa.Sign(priv, prepared.Inputs[0].Payload)
	r := sig.R()
	s := sig.S()
	var rBytes, sBytes [32]byte
	r.PutBytesUnchecked(rBytes[:])
	s.PutBytesUnchecked(sBytes[:])
	sig65 := make([]byte, 65)
	copy(sig65[:32], rBytes[:])
	copy(sig65[32:64], sBytes[:])
	sig65[64] = 0

	blob, err := xrp.Assemble(plan, []xrp.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig65}})
	if err != nil {
		t.Fatal(err)
	}
	if err := xrp.VerifySigned(blob, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	hash, err := xrp.TxHash(blob)
	if err != nil || len(hash) != 64 {
		t.Fatalf("hash=%s err=%v", hash, err)
	}
}
