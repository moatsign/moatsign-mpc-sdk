package ckb_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/ckb"
)

func TestWrongHRPAndScriptRejected(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	main, err := ckb.SecpBlake160AddressFromCompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	test, err := ckb.SecpBlake160AddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(main, "ckb") || !strings.HasPrefix(test, "ckt") {
		t.Fatalf("hrp main=%s test=%s", main, test)
	}
	plan := samplePlan(t, pub, test, true)
	plan.Network = "mainnet" // pudge addr on mainnet must fail
	if _, err := ckb.Prepare(plan); err == nil {
		t.Fatal("expected wrong HRP rejection")
	}
	plan = samplePlan(t, pub, test, true)
	plan.Inputs[0].LockArgs = strings.Repeat("00", 20)
	if _, err := ckb.Prepare(plan); err == nil {
		t.Fatal("expected wrong lock_args rejection")
	}
}

func TestPrepareAssembleVerifyRoundtrip(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, err := ckb.SecpBlake160AddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	plan := samplePlan(t, pub, addr, true)
	prepared, err := ckb.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 1 {
		t.Fatalf("inputs=%d", len(prepared.Inputs))
	}
	compact, err := ecdsa.SignCompact(priv, prepared.Inputs[0].Payload, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(compact) != 65 {
		t.Fatalf("compact len %d", len(compact))
	}
	lock := append(append([]byte(nil), compact[1:]...), compact[0]-27)
	raw, err := ckb.Assemble(plan, []ckb.Signature{{InputID: "0", Sig: lock}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := ckb.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestDuplicateCellOutpointRejected(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, _ := ckb.SecpBlake160AddressFromCompressedPubkey(pub, true)
	plan := samplePlan(t, pub, addr, true)
	plan.Inputs = append(plan.Inputs, plan.Inputs[0])
	if _, err := ckb.Prepare(plan); err == nil {
		t.Fatal("expected duplicate outpoint rejection")
	}
}

func samplePlan(t *testing.T, pub []byte, source string, testnet bool) ckb.CellPlan {
	t.Helper()
	changePriv, _ := btcec.NewPrivateKey()
	recipPriv, _ := btcec.NewPrivateKey()
	change, err := ckb.SecpBlake160AddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), testnet)
	if err != nil {
		t.Fatal(err)
	}
	recip, err := ckb.SecpBlake160AddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), testnet)
	if err != nil {
		t.Fatal(err)
	}
	args, err := ckb.Blake160(pub)
	if err != nil {
		t.Fatal(err)
	}
	txid := sha256.Sum256([]byte("ckb-cell-a"))
	net := "pudge"
	if !testnet {
		net = "mainnet"
	}
	return ckb.CellPlan{
		Schema: ckb.PlanSchemaName, SchemaVersion: ckb.PlanSchemaVersion, Network: net,
		Inputs: []ckb.CellInput{{
			TxHash: hex.EncodeToString(txid[:]), Index: 0,
			CapacityShannon: "20000000000", SourceAddress: source,
			LockCodeHash: hex.EncodeToString(ckb.Secp256k1Blake160SighashAllTypeHash),
			LockHashType: "type", LockArgs: hex.EncodeToString(args), Path: "0/0",
		}},
		RecipientAddress: recip, ChangeAddress: change,
		TargetShannon: "10000000000", ChangeShannon: "9000000000", FeeShannon: "1000000000",
	}
}
