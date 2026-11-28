package ltc_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/ltc"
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
	addrA, err := ltc.P2WPKHAddress(pubA, ltc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}
	addrB, err := ltc.P2WPKHAddress(pubB, ltc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(addrA, "rltc1") || !strings.HasPrefix(addrB, "rltc1") {
		t.Fatalf("want rltc1 addresses, got %s / %s", addrA, addrB)
	}

	privC, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	change, err := ltc.P2WPKHAddress(privC.PubKey().SerializeCompressed(), ltc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}

	recipPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	recip, err := ltc.P2WPKHAddress(recipPriv.PubKey().SerializeCompressed(), ltc.NetworkRegtest)
	if err != nil {
		t.Fatal(err)
	}

	txid1 := sha256.Sum256([]byte("utxo-a"))
	txid2 := sha256.Sum256([]byte("utxo-b"))
	plan := ltc.TransferPlan{
		Network: ltc.NetworkRegtest,
		Inputs: []ltc.Input{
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

	prepared, err := ltc.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 2 {
		t.Fatalf("inputs=%d", len(prepared.Inputs))
	}

	sigs := make([]ltc.Signature, 2)
	for i, priv := range []*btcec.PrivateKey{privA, privB} {
		digest := prepared.Inputs[i].Payload
		sig := ecdsa.Sign(priv, digest)
		r := sig.R()
		s := sig.S()
		var rBytes, sBytes [32]byte
		r.PutBytesUnchecked(rBytes[:])
		s.PutBytesUnchecked(sBytes[:])
		packed := make([]byte, 65)
		copy(packed[:32], rBytes[:])
		copy(packed[32:64], sBytes[:])
		packed[64] = 0
		sigs[i] = ltc.Signature{InputID: prepared.Inputs[i].InputID, Sig: packed}
	}

	raw, err := ltc.Assemble(plan, sigs)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := ltc.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	txid, err := ltc.TxID(raw)
	if err != nil || len(txid) != 64 {
		t.Fatalf("TxID: %v %q", err, txid)
	}
}
