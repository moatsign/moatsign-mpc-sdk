package chainplan_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/ckb"
	"github.com/moatsign/moatsign-mpc-sdk/kaspa"
)

func TestKaspaOccupancyKeysConflictOnSameOutpoint(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, err := kaspa.ECDSAAddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	changePriv, _ := btcec.NewPrivateKey()
	change, _ := kaspa.ECDSAAddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), true)
	recipPriv, _ := btcec.NewPrivateKey()
	recip, _ := kaspa.ECDSAAddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), true)
	scriptHex, _ := kaspa.ScriptPublicKeyHexFromAddress(addr)
	txid := sha256.Sum256([]byte("kaspa-occ"))
	plan := kaspa.UTXOPlan{
		Schema: kaspa.PlanSchemaName, SchemaVersion: kaspa.PlanSchemaVersion,
		Network: "testnet", Sighash: kaspa.PlanSighashAll,
		Inputs: []kaspa.UTXOInput{{
			TxID: hex.EncodeToString(txid[:]), Index: 0, ValueSompi: 200_000_000,
			SourceAddress: addr, ScriptPublicKeyHex: scriptHex,
		}},
		RecipientAddress: recip, ChangeAddress: change,
		TargetSompi: 100_000_000, ChangeSompi: 90_000_000, FeeSompi: 10_000_000, MassBudget: 10_000_000,
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("kaspa")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyKaspaOutpoint {
		t.Fatalf("occs=%+v err=%v", occs, err)
	}
	plan2 := plan
	plan2.TargetSompi = 80_000_000
	plan2.ChangeSompi = 110_000_000
	body2, _ := json.Marshal(plan2)
	occs2, err := a.OccupancyKeys(body2)
	if err != nil {
		t.Fatal(err)
	}
	if occs[0].Identity != occs2[0].Identity {
		t.Fatalf("same outpoint should collide: %s vs %s", occs[0].Identity, occs2[0].Identity)
	}
}

func TestCKBOccupancyKeysConflictOnSameCell(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, err := ckb.SecpBlake160AddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	changePriv, _ := btcec.NewPrivateKey()
	change, _ := ckb.SecpBlake160AddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), true)
	recipPriv, _ := btcec.NewPrivateKey()
	recip, _ := ckb.SecpBlake160AddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), true)
	args, _ := ckb.Blake160(pub)
	txid := sha256.Sum256([]byte("ckb-occ"))
	plan := ckb.CellPlan{
		Schema: ckb.PlanSchemaName, SchemaVersion: ckb.PlanSchemaVersion, Network: "pudge",
		Inputs: []ckb.CellInput{{
			TxHash: hex.EncodeToString(txid[:]), Index: 0, CapacityShannon: "20000000000",
			SourceAddress: addr, LockCodeHash: hex.EncodeToString(ckb.Secp256k1Blake160SighashAllTypeHash),
			LockHashType: "type", LockArgs: hex.EncodeToString(args),
		}},
		RecipientAddress: recip, ChangeAddress: change,
		TargetShannon: "10000000000", ChangeShannon: "9000000000", FeeShannon: "1000000000",
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("ckb")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyCKBOutpoint {
		t.Fatalf("occs=%+v err=%v", occs, err)
	}
	plan2 := plan
	plan2.TargetShannon = "8000000000"
	plan2.ChangeShannon = "11000000000"
	body2, _ := json.Marshal(plan2)
	occs2, err := a.OccupancyKeys(body2)
	if err != nil {
		t.Fatal(err)
	}
	if occs[0].Identity != occs2[0].Identity {
		t.Fatalf("same cell should collide: %s vs %s", occs[0].Identity, occs2[0].Identity)
	}
}
