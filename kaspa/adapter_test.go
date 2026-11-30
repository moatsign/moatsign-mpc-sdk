package kaspa_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/kaspa"
)

func TestWrongNetworkHRPRejected(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	main, err := kaspa.ECDSAAddressFromCompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	test, err := kaspa.ECDSAAddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := kaspa.ValidateAddressForNetwork("testnet", main); err == nil {
		t.Fatal("expected mainnet addr rejected on testnet")
	}
	if err := kaspa.ValidateAddressForNetwork("mainnet", test); err == nil {
		t.Fatal("expected testnet addr rejected on mainnet")
	}
	if !strings.HasPrefix(test, "kaspatest:") {
		t.Fatalf("testnet HRP: %s", test)
	}
	if !strings.HasPrefix(main, "kaspa:") {
		t.Fatalf("mainnet HRP: %s", main)
	}
}

func TestPrepareAssembleVerifyRoundtrip(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	changePriv, _ := btcec.NewPrivateKey()
	recipPriv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, err := kaspa.ECDSAAddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	change, _ := kaspa.ECDSAAddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), true)
	recip, _ := kaspa.ECDSAAddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), true)
	scriptHex, err := kaspa.ScriptPublicKeyHexFromAddress(addr)
	if err != nil {
		t.Fatal(err)
	}
	txid := sha256.Sum256([]byte("kaspa-utxo-a"))
	plan := kaspa.UTXOPlan{
		Schema: kaspa.PlanSchemaName, SchemaVersion: kaspa.PlanSchemaVersion,
		Network: "testnet", Sighash: kaspa.PlanSighashAll,
		Inputs: []kaspa.UTXOInput{{
			TxID: hex.EncodeToString(txid[:]), Index: 0, ValueSompi: 200_000_000,
			SourceAddress: addr, ScriptPublicKeyHex: scriptHex, BlockDAAScore: 1, Path: "0/0",
		}},
		RecipientAddress: recip, ChangeAddress: change,
		TargetSompi: 100_000_000, ChangeSompi: 90_000_000, FeeSompi: 10_000_000, MassBudget: 10_000_000,
	}
	prepared, err := kaspa.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 1 {
		t.Fatalf("inputs=%d", len(prepared.Inputs))
	}
	sig := ecdsa.Sign(priv, prepared.Inputs[0].Payload)
	var rBytes, sBytes [32]byte
	r := sig.R()
	s := sig.S()
	r.PutBytesUnchecked(rBytes[:])
	s.PutBytesUnchecked(sBytes[:])
	out := make([]byte, 65)
	copy(out[:32], rBytes[:])
	copy(out[32:64], sBytes[:])
	out[64] = 0
	raw, err := kaspa.Assemble(plan, []kaspa.Signature{{InputID: "0", Sig: out}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := kaspa.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestDuplicateOutpointRejected(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, _ := kaspa.ECDSAAddressFromCompressedPubkey(pub, true)
	changePriv, _ := btcec.NewPrivateKey()
	change, _ := kaspa.ECDSAAddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), true)
	recipPriv, _ := btcec.NewPrivateKey()
	recip, _ := kaspa.ECDSAAddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), true)
	scriptHex, _ := kaspa.ScriptPublicKeyHexFromAddress(addr)
	txid := sha256.Sum256([]byte("kaspa-dup"))
	plan := kaspa.UTXOPlan{
		Schema: kaspa.PlanSchemaName, SchemaVersion: kaspa.PlanSchemaVersion,
		Network: "testnet", Sighash: kaspa.PlanSighashAll,
		Inputs: []kaspa.UTXOInput{
			{TxID: hex.EncodeToString(txid[:]), Index: 0, ValueSompi: 100_000_000, SourceAddress: addr, ScriptPublicKeyHex: scriptHex},
			{TxID: hex.EncodeToString(txid[:]), Index: 0, ValueSompi: 80_000_000, SourceAddress: addr, ScriptPublicKeyHex: scriptHex},
		},
		RecipientAddress: recip, ChangeAddress: change,
		TargetSompi: 100_000_000, ChangeSompi: 70_000_000, FeeSompi: 10_000_000, MassBudget: 10_000_000,
	}
	if _, err := kaspa.Prepare(plan); err == nil {
		t.Fatal("expected duplicate outpoint rejection")
	}
}
