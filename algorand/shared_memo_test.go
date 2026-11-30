package algorand_test

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	sdka "github.com/moatsign/moatsign-mpc-sdk/algorand"
)

func TestOccupancyKeysDistinguishNotes(t *testing.T) {
	_, plan1 := testPlan(t)
	plan2 := plan1
	plan2.Note = "other-route"
	a, err := chainplan.Lookup("algorand")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(plan1)
	b2, _ := json.Marshal(plan2)
	o1, err := a.OccupancyKeys(b1)
	if err != nil {
		t.Fatal(err)
	}
	o2, err := a.OccupancyKeys(b2)
	if err != nil {
		t.Fatal(err)
	}
	if o1[0].Identity == o2[0].Identity {
		t.Fatal("different notes must distinguish occupancy")
	}
	if !strings.Contains(o1[0].Identity, "#note:shared-memo-route") {
		t.Fatalf("identity=%s", o1[0].Identity)
	}
}

func TestAssembleVerifyPreservesNote(t *testing.T) {
	priv, plan := testPlan(t)
	prepared, err := sdka.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := sdka.Assemble(plan, []sdka.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	if err := sdka.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	bad := plan
	bad.Note = "tampered"
	if err := sdka.VerifySigned(raw, bad); err == nil {
		t.Fatal("expected VerifySigned fail on note rewrite")
	}
}