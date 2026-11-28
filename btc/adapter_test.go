package btc_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/btc"
)

func TestPrepareAssembleVerifyTwoInputs(t *testing.T) {
	privA, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privB, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubA := privA.PubKey().SerializeCompressed()
	pubB := privB.PubKey().SerializeCompressed()
	addrA, err := btc.P2WPKHAddress(pubA, btc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}
	addrB, err := btc.P2WPKHAddress(pubB, btc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}
	change, err := btc.P2WPKHAddress(pubA, btc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}
	// Distinct change: derive from a third key.
	privC, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	change, err = btc.P2WPKHAddress(privC.PubKey().SerializeCompressed(), btc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}
	_ = change

	recipPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	recip, err := btc.P2WPKHAddress(recipPriv.PubKey().SerializeCompressed(), btc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}

	txid1 := sha256.Sum256([]byte("utxo-a"))
	txid2 := sha256.Sum256([]byte("utxo-b"))
	plan := btc.TransferPlan{
		Network: btc.NetworkRegtest,
		Inputs: []btc.Input{
			{
				TxID:                hex.EncodeToString(txid1[:]),
				Vout:                0,
				ValueSats:           100_000,
				SourceAddress:       addrA,
				PubKeyCompressedHex: hex.EncodeToString(pubA),
				Path:                "0/0",
			},
			{
				TxID:                hex.EncodeToString(txid2[:]),
				Vout:                1,
				ValueSats:           80_000,
				SourceAddress:       addrB,
				PubKeyCompressedHex: hex.EncodeToString(pubB),
				Path:                "0/1",
			},
		},
		RecipientAddress: recip,
		TargetSats:       120_000,
		ChangeAddress:    change,
		ChangeSats:       50_000,
		FeeSats:          10_000,
	}

	prepared, err := btc.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 2 {
		t.Fatalf("inputs=%d", len(prepared.Inputs))
	}

	sigs := make([]btc.Signature, 2)
	for i, priv := range []*btcec.PrivateKey{privA, privB} {
		digest := prepared.Inputs[i].Payload
		sig := ecdsa.Sign(priv, digest)
		r := sig.R()
		s := sig.S()
		var rBytes, sBytes [32]byte
		r.PutBytesUnchecked(rBytes[:])
		s.PutBytesUnchecked(sBytes[:])
		// recovery id unused by Assemble verify path beyond bounds check
		packed := make([]byte, 65)
		copy(packed[:32], rBytes[:])
		copy(packed[32:64], sBytes[:])
		packed[64] = 0
		sigs[i] = btc.Signature{InputID: prepared.Inputs[i].InputID, Sig: packed}
	}

	raw, err := btc.Assemble(plan, sigs)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := btc.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	txid, err := btc.TxID(raw)
	if err != nil || len(txid) != 64 {
		t.Fatalf("TxID: %v %q", err, txid)
	}
}
