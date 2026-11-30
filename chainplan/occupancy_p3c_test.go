package chainplan_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/near"
)

func TestNearOccupancyKeysConflictOnSameAccessKeyNonce(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	from, err := near.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := near.FormatNearPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	plan := near.TransferPlan{
		Network: near.NetworkLocal, Schema: near.PlanSchemaName, SchemaVersion: near.PlanSchemaVersion,
		SignerID: from, ReceiverID: "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
		PublicKey: pk, Nonce: "7",
		BlockHash: "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
		AmountYocto: "1000", Gas: "0",
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("near")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyNearAccessKey {
		t.Fatalf("occs=%+v err=%v", occs, err)
	}
	plan2 := plan
	plan2.AmountYocto = "2000"
	body2, _ := json.Marshal(plan2)
	occs2, _ := a.OccupancyKeys(body2)
	if occs[0].Identity != occs2[0].Identity {
		t.Fatalf("same access key+nonce must collide: %s vs %s", occs[0].Identity, occs2[0].Identity)
	}
	plan3 := plan
	plan3.Nonce = "8"
	body3, _ := json.Marshal(plan3)
	occs3, _ := a.OccupancyKeys(body3)
	if occs[0].Identity == occs3[0].Identity {
		t.Fatal("different nonce must not collide")
	}
}

func TestNearBindNetworkRejectsWrongNetwork(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	from, _ := near.AddressFromPubKey(pub)
	pk, _ := near.FormatNearPublicKey(pub)
	plan := near.TransferPlan{
		Network: near.NetworkLocal, Schema: near.PlanSchemaName, SchemaVersion: near.PlanSchemaVersion,
		SignerID: from, ReceiverID: "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
		PublicKey: pk, Nonce: "1",
		BlockHash: "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
		AmountYocto: "1000", Gas: "0",
	}
	body, _ := json.Marshal(plan)
	a, _ := chainplan.Lookup("near")
	if err := a.BindNetwork(near.NetworkLocal, "", body); err != nil {
		t.Fatal(err)
	}
	if err := a.BindNetwork("aptos-local", "", body); err == nil {
		t.Fatal("near must reject aptos host network")
	}
}
