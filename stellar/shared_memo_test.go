package stellar_test

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	sdks "github.com/moatsign/moatsign-mpc-sdk/stellar"
)

func TestOccupancyKeysDistinguishMemoIDs(t *testing.T) {
	_, plan1 := testPlan(t)
	plan2 := plan1
	plan2.MemoID = "9002"
	a, err := chainplan.Lookup("stellar")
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
		t.Fatal("different memo IDs must distinguish occupancy")
	}
	if !strings.Contains(o1[0].Identity, "#memo_id:9001") {
		t.Fatalf("identity=%s", o1[0].Identity)
	}
}

func TestAssembleVerifyPreservesMemoID(t *testing.T) {
	priv, plan := testPlan(t)
	prepared, err := sdks.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := sdks.Assemble(plan, []sdks.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	if err := sdks.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	bad := plan
	bad.MemoID = "9002"
	if err := sdks.VerifySigned(raw, bad); err == nil {
		t.Fatal("expected VerifySigned fail on memoId rewrite")
	}
}