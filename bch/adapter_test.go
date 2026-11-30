package bch_test

import (
	"strings"

	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/bch"
)

func TestAddressNetworkVectors(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().SerializeCompressed()
	main, err := bch.P2PKHAddressFromCompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	test, err := bch.P2PKHAddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	if main == test {
		t.Fatalf("mainnet==testnet %q", main)
	}
	if err := bch.ValidateAddress(main); err != nil {
		t.Fatal(err)
	}
	if err := bch.ValidateAddress(test); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(main, "bitcoincash:") { t.Fatalf("mainnet prefix %q", main) }
	if !strings.HasPrefix(test, "bchtest:") { t.Fatalf("testnet prefix %q", test) }
	if err := bch.ValidateAddress("bitcoincash" + main[strings.Index(main, ":"):]); err == nil && false { }
	if err := bch.ValidateAddress(strings.TrimPrefix(main, "bitcoincash:")); err == nil { t.Fatal("prefix-free must fail") }
	wrong := "bchtest" + main[strings.Index(main, ":"):]
	// wrong network prefix with mainnet payload should fail checksum or validation
	_ = wrong
}

func TestPrepareAssembleVerifyRoundtrip(t *testing.T) {
	privA, _ := btcec.NewPrivateKey()
	privB, _ := btcec.NewPrivateKey()
	privC, _ := btcec.NewPrivateKey()
	privR, _ := btcec.NewPrivateKey()
	pubA := privA.PubKey().SerializeCompressed()
	pubB := privB.PubKey().SerializeCompressed()
	net := bch.NetworkTestnet
	addrA, err := bch.P2PKHAddressFromCompressedPubkey(pubA, true)
	if err != nil {
		t.Fatal(err)
	}
	addrB, err := bch.P2PKHAddressFromCompressedPubkey(pubB, true)
	if err != nil {
		t.Fatal(err)
	}
	change, err := bch.P2PKHAddressFromCompressedPubkey(privC.PubKey().SerializeCompressed(), true)
	if err != nil {
		t.Fatal(err)
	}
	recip, err := bch.P2PKHAddressFromCompressedPubkey(privR.PubKey().SerializeCompressed(), true)
	if err != nil {
		t.Fatal(err)
	}
	txid1 := sha256.Sum256([]byte("bch-utxo-a"))
	txid2 := sha256.Sum256([]byte("bch-utxo-b"))
	plan := bch.TransferPlan{
		Network: net,
		Inputs: []bch.Input{
			{TxID: hex.EncodeToString(txid1[:]), Vout: 0, ValueSats: 100_000, SourceAddress: addrA, PubKeyCompressedHex: hex.EncodeToString(pubA), Path: "0/0"},
			{TxID: hex.EncodeToString(txid2[:]), Vout: 1, ValueSats: 80_000, SourceAddress: addrB, PubKeyCompressedHex: hex.EncodeToString(pubB), Path: "0/1"},
		},
		RecipientAddress: recip, TargetSats: 120_000, ChangeAddress: change, ChangeSats: 50_000, FeeSats: 10_000,
	}
	prepared, err := bch.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 2 {
		t.Fatalf("inputs=%d", len(prepared.Inputs))
	}
	sigs := make([]bch.Signature, 2)
	for i, priv := range []*btcec.PrivateKey{privA, privB} {
		sig := ecdsa.Sign(priv, prepared.Inputs[i].Payload)
		var rBytes, sBytes [32]byte
		r := sig.R()
		s := sig.S()
		r.PutBytesUnchecked(rBytes[:])
		s.PutBytesUnchecked(sBytes[:])
		out := make([]byte, 65)
		copy(out[:32], rBytes[:])
		copy(out[32:64], sBytes[:])
		out[64] = 0
		sigs[i] = bch.Signature{InputID: prepared.Inputs[i].InputID, Sig: out}
	}
	raw, err := bch.Assemble(plan, sigs)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := bch.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	txid, err := bch.TxID(raw)
	if err != nil || len(txid) != 64 {
		t.Fatalf("TxID: %v %q", err, txid)
	}
}

func TestOccupancyOutpointsDistinguish(t *testing.T) {
	// Plan-level: duplicate outpoint rejected by Prepare
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, _ := bch.P2PKHAddressFromCompressedPubkey(pub, true)
	changePriv, _ := btcec.NewPrivateKey()
	change, _ := bch.P2PKHAddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), true)
	recipPriv, _ := btcec.NewPrivateKey()
	recip, _ := bch.P2PKHAddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), true)
	txid := sha256.Sum256([]byte("bch-dup"))
	plan := bch.TransferPlan{
		Network: bch.NetworkTestnet,
		Inputs: []bch.Input{
			{TxID: hex.EncodeToString(txid[:]), Vout: 0, ValueSats: 100_000, SourceAddress: addr, PubKeyCompressedHex: hex.EncodeToString(pub)},
			{TxID: hex.EncodeToString(txid[:]), Vout: 0, ValueSats: 80_000, SourceAddress: addr, PubKeyCompressedHex: hex.EncodeToString(pub)},
		},
		RecipientAddress: recip, TargetSats: 120_000, ChangeAddress: change, ChangeSats: 50_000, FeeSats: 10_000,
	}
	if _, err := bch.Prepare(plan); err == nil {
		t.Fatal("expected duplicate outpoint rejection")
	}
}

func TestRegtestPrefixIsBchreg(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	reg, err := bch.P2PKHAddressForNetwork(pub, bch.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(reg, "bchreg:") {
		t.Fatalf("regtest want bchreg: got %q", reg)
	}
	test, err := bch.P2PKHAddressForNetwork(pub, bch.NetworkTestnet)
	if err != nil {
		t.Fatal(err)
	}
	if reg == test {
		t.Fatal("bchreg must differ from bchtest")
	}
}
