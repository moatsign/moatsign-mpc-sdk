package doge_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/doge"
)

func TestAddressNetworkVectors(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().SerializeCompressed()
	main, err := doge.P2PKHAddressFromCompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	test, err := doge.P2PKHAddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	if main == test {
		t.Fatalf("mainnet==testnet %q", main)
	}
	if err := doge.ValidateAddress(main); err != nil {
		t.Fatal(err)
	}
	if err := doge.ValidateAddress(test); err != nil {
		t.Fatal(err)
	}
	if main[0] != 'D' { t.Fatalf("mainnet want D… got %q", main) }
	if test[0] != 'n' { t.Fatalf("testnet want n… got %q", test) }
	// MPC-owned doge plan vectors (signer has no FrozenPlan).
}

func TestPrepareAssembleVerifyRoundtrip(t *testing.T) {
	privA, _ := btcec.NewPrivateKey()
	privB, _ := btcec.NewPrivateKey()
	privC, _ := btcec.NewPrivateKey()
	privR, _ := btcec.NewPrivateKey()
	pubA := privA.PubKey().SerializeCompressed()
	pubB := privB.PubKey().SerializeCompressed()
	net := doge.NetworkTestnet
	addrA, err := doge.P2PKHAddressFromCompressedPubkey(pubA, true)
	if err != nil {
		t.Fatal(err)
	}
	addrB, err := doge.P2PKHAddressFromCompressedPubkey(pubB, true)
	if err != nil {
		t.Fatal(err)
	}
	change, err := doge.P2PKHAddressFromCompressedPubkey(privC.PubKey().SerializeCompressed(), true)
	if err != nil {
		t.Fatal(err)
	}
	recip, err := doge.P2PKHAddressFromCompressedPubkey(privR.PubKey().SerializeCompressed(), true)
	if err != nil {
		t.Fatal(err)
	}
	txid1 := sha256.Sum256([]byte("doge-utxo-a"))
	txid2 := sha256.Sum256([]byte("doge-utxo-b"))
	plan := doge.TransferPlan{
		Network: net,
		Inputs: []doge.Input{
			{TxID: hex.EncodeToString(txid1[:]), Vout: 0, ValueSats: 100_000, SourceAddress: addrA, PubKeyCompressedHex: hex.EncodeToString(pubA), Path: "0/0"},
			{TxID: hex.EncodeToString(txid2[:]), Vout: 1, ValueSats: 80_000, SourceAddress: addrB, PubKeyCompressedHex: hex.EncodeToString(pubB), Path: "0/1"},
		},
		RecipientAddress: recip, TargetSats: 120_000, ChangeAddress: change, ChangeSats: 50_000, FeeSats: 10_000,
	}
	prepared, err := doge.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 2 {
		t.Fatalf("inputs=%d", len(prepared.Inputs))
	}
	sigs := make([]doge.Signature, 2)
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
		sigs[i] = doge.Signature{InputID: prepared.Inputs[i].InputID, Sig: out}
	}
	raw, err := doge.Assemble(plan, sigs)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := doge.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	txid, err := doge.TxID(raw)
	if err != nil || len(txid) != 64 {
		t.Fatalf("TxID: %v %q", err, txid)
	}
}

func TestOccupancyOutpointsDistinguish(t *testing.T) {
	// Plan-level: duplicate outpoint rejected by Prepare
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, _ := doge.P2PKHAddressFromCompressedPubkey(pub, true)
	changePriv, _ := btcec.NewPrivateKey()
	change, _ := doge.P2PKHAddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), true)
	recipPriv, _ := btcec.NewPrivateKey()
	recip, _ := doge.P2PKHAddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), true)
	txid := sha256.Sum256([]byte("doge-dup"))
	plan := doge.TransferPlan{
		Network: doge.NetworkTestnet,
		Inputs: []doge.Input{
			{TxID: hex.EncodeToString(txid[:]), Vout: 0, ValueSats: 100_000, SourceAddress: addr, PubKeyCompressedHex: hex.EncodeToString(pub)},
			{TxID: hex.EncodeToString(txid[:]), Vout: 0, ValueSats: 80_000, SourceAddress: addr, PubKeyCompressedHex: hex.EncodeToString(pub)},
		},
		RecipientAddress: recip, TargetSats: 120_000, ChangeAddress: change, ChangeSats: 50_000, FeeSats: 10_000,
	}
	if _, err := doge.Prepare(plan); err == nil {
		t.Fatal("expected duplicate outpoint rejection")
	}
}

func TestRegtestVersionDistinctFromTestnet(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	test, err := doge.P2PKHAddressForNetwork(pub, doge.NetworkTestnet)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := doge.P2PKHAddressForNetwork(pub, doge.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}
	if test == reg {
		t.Fatalf("regtest must not equal testnet address: %q", test)
	}
}
