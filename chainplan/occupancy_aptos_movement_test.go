package chainplan_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/aptos"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/movement"
)

func TestAptosOccupancyKeysConflictOnSameSequence(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	from, err := aptos.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	plan := aptos.TransferPlan{
		Network: aptos.NetworkLocal, ChainID: "2", SequenceNumber: "9",
		FromAddress: from, ToAddress: "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount: "1000", MaxGasAmount: "2000", GasUnitPrice: "100", ExpirationTimestampSecs: "2000000000",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("aptos")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyAptosAccount {
		t.Fatalf("occs=%+v err=%v", occs, err)
	}
	plan2 := plan
	plan2.Amount = "2000"
	body2, _ := json.Marshal(plan2)
	occs2, _ := a.OccupancyKeys(body2)
	if occs[0].Identity != occs2[0].Identity {
		t.Fatalf("same sequence must collide: %s vs %s", occs[0].Identity, occs2[0].Identity)
	}
}

func TestMovementOccupancyKeysConflictOnSameSequence(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	from, _ := movement.AddressFromPubKey(pub)
	plan := movement.TransferPlan{
		Network: movement.NetworkLocal, ChainID: "250", SequenceNumber: "3",
		FromAddress: from, ToAddress: "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount: "1000", MaxGasAmount: "2000", GasUnitPrice: "100", ExpirationTimestampSecs: "2000000000",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("movement")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyMovementAccount {
		t.Fatalf("occs=%+v err=%v", occs, err)
	}
	plan2 := plan
	plan2.Amount = "50"
	body2, _ := json.Marshal(plan2)
	occs2, _ := a.OccupancyKeys(body2)
	if occs[0].Identity != occs2[0].Identity {
		t.Fatalf("same sequence must collide")
	}
}

func TestAptosBindNetworkRejectsMovementHost(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	from, _ := aptos.AddressFromPubKey(pub)
	plan := aptos.TransferPlan{
		Network: aptos.NetworkLocal, ChainID: "2", SequenceNumber: "0",
		FromAddress: from, ToAddress: "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount: "1", MaxGasAmount: "1", GasUnitPrice: "1", ExpirationTimestampSecs: "2000000000",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	body, _ := json.Marshal(plan)
	a, _ := chainplan.Lookup("aptos")
	if err := a.BindNetwork(aptos.NetworkLocal, "", body); err != nil {
		t.Fatalf("match: %v", err)
	}
	if err := a.BindNetwork(movement.NetworkLocal, "", body); err == nil {
		t.Fatal("aptos must reject movement host network")
	}
}

func TestMovementBindNetworkRejectsAptosHost(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	from, _ := movement.AddressFromPubKey(pub)
	plan := movement.TransferPlan{
		Network: movement.NetworkLocal, ChainID: "250", SequenceNumber: "0",
		FromAddress: from, ToAddress: "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount: "1", MaxGasAmount: "1", GasUnitPrice: "1", ExpirationTimestampSecs: "2000000000",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	body, _ := json.Marshal(plan)
	a, _ := chainplan.Lookup("movement")
	if err := a.BindNetwork(movement.NetworkLocal, "", body); err != nil {
		t.Fatalf("match: %v", err)
	}
	if err := a.BindNetwork(aptos.NetworkLocal, "", body); err == nil {
		t.Fatal("movement must reject aptos host network")
	}
}
