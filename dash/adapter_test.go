package dash_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/dash"
)

func TestAddressNetworkVectors(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().SerializeCompressed()
	main, err := dash.P2PKHAddressFromCompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	test, err := dash.P2PKHAddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	if main == test {
		t.Fatalf("mainnet==testnet %q", main)
	}
	if err := dash.ValidateAddress(main); err != nil {
		t.Fatal(err)
	}
	if err := dash.ValidateAddress(test); err != nil {
		t.Fatal(err)
	}
	if main[0] != 'X' { t.Fatalf("mainnet want X… got %q", main) }
	if test[0] != 'y' { t.Fatalf("testnet want y… got %q", test) }
}

func TestPrepareAssembleVerifyRoundtrip(t *testing.T) {
	privA, _ := btcec.NewPrivateKey()
	privB, _ := btcec.NewPrivateKey()
	privC, _ := btcec.NewPrivateKey()
	privR, _ := btcec.NewPrivateKey()
	pubA := privA.PubKey().SerializeCompressed()
	pubB := privB.PubKey().SerializeCompressed()
	net := dash.NetworkTestnet
	addrA, err := dash.P2PKHAddressFromCompressedPubkey(pubA, true)
	if err != nil {
		t.Fatal(err)
	}
	addrB, err := dash.P2PKHAddressFromCompressedPubkey(pubB, true)
	if err != nil {
		t.Fatal(err)
	}
	change, err := dash.P2PKHAddressFromCompressedPubkey(privC.PubKey().SerializeCompressed(), true)
	if err != nil {
		t.Fatal(err)
	}
	recip, err := dash.P2PKHAddressFromCompressedPubkey(privR.PubKey().SerializeCompressed(), true)
	if err != nil {
		t.Fatal(err)
	}
	txid1 := sha256.Sum256([]byte("dash-utxo-a"))
	txid2 := sha256.Sum256([]byte("dash-utxo-b"))
	plan := dash.TransferPlan{
		Network: net,
		Inputs: []dash.Input{
			{TxID: hex.EncodeToString(txid1[:]), Vout: 0, ValueSats: 100_000, SourceAddress: addrA, PubKeyCompressedHex: hex.EncodeToString(pubA), Path: "0/0"},
			{TxID: hex.EncodeToString(txid2[:]), Vout: 1, ValueSats: 80_000, SourceAddress: addrB, PubKeyCompressedHex: hex.EncodeToString(pubB), Path: "0/1"},
		},
		RecipientAddress: recip, TargetSats: 120_000, ChangeAddress: change, ChangeSats: 50_000, FeeSats: 10_000,
	}
	prepared, err := dash.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 2 {
		t.Fatalf("inputs=%d", len(prepared.Inputs))
	}
	sigs := make([]dash.Signature, 2)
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
		sigs[i] = dash.Signature{InputID: prepared.Inputs[i].InputID, Sig: out}
	}
	raw, err := dash.Assemble(plan, sigs)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := dash.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	txid, err := dash.TxID(raw)
	if err != nil || len(txid) != 64 {
		t.Fatalf("TxID: %v %q", err, txid)
	}
}

func TestOccupancyOutpointsDistinguish(t *testing.T) {
	// Plan-level: duplicate outpoint rejected by Prepare
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, _ := dash.P2PKHAddressFromCompressedPubkey(pub, true)
	changePriv, _ := btcec.NewPrivateKey()
	change, _ := dash.P2PKHAddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), true)
	recipPriv, _ := btcec.NewPrivateKey()
	recip, _ := dash.P2PKHAddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), true)
	txid := sha256.Sum256([]byte("dash-dup"))
	plan := dash.TransferPlan{
		Network: dash.NetworkTestnet,
		Inputs: []dash.Input{
			{TxID: hex.EncodeToString(txid[:]), Vout: 0, ValueSats: 100_000, SourceAddress: addr, PubKeyCompressedHex: hex.EncodeToString(pub)},
			{TxID: hex.EncodeToString(txid[:]), Vout: 0, ValueSats: 80_000, SourceAddress: addr, PubKeyCompressedHex: hex.EncodeToString(pub)},
		},
		RecipientAddress: recip, TargetSats: 120_000, ChangeAddress: change, ChangeSats: 50_000, FeeSats: 10_000,
	}
	if _, err := dash.Prepare(plan); err == nil {
		t.Fatal("expected duplicate outpoint rejection")
	}
}
