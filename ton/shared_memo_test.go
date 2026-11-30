package ton_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	sdkton "github.com/moatsign/moatsign-mpc-sdk/ton"
)

func tonPlanWithMemo(t *testing.T, comment string) (ed25519.PrivateKey, sdkton.TransferPlan) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	from, err := sdkton.AddressFromPubKey(pub, sdkton.NetworkGlobalIDTestnet)
	if err != nil {
		t.Fatal(err)
	}
	plan := sdkton.TransferPlan{
		NetworkGlobalID:  sdkton.NetworkGlobalIDTestnet,
		FromAddress:      from,
		ToAddress:        "0:1111111111111111111111111111111111111111111111111111111111111111",
		AmountNanoTON:    100_000_000,
		Seqno:            1,
		ValidUntil:       2_000_000_000,
		SendMode:         sdkton.DefaultSendMode,
		Bounce:           false,
		IncludeStateInit: false,
		Comment:          comment,
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	return priv, plan
}

func TestPrepareRejectsMissingMemo(t *testing.T) {
	_, plan := tonPlanWithMemo(t, "x")
	plan.Comment = ""
	if _, err := sdkton.Prepare(plan); err == nil || !strings.Contains(err.Error(), "memo") {
		t.Fatalf("want memo required, got %v", err)
	}
	a, err := chainplan.Lookup("ton")
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Prepare(body); err == nil {
		t.Fatal("chainplan Prepare must reject missing comment")
	}
	if _, err := a.OccupancyKeys(body); err == nil {
		t.Fatal("OccupancyKeys must reject missing comment")
	}
}

func TestOccupancyKeysDistinguishMemos(t *testing.T) {
	_, plan1 := tonPlanWithMemo(t, "memo-a")
	plan2 := plan1
	plan2.Comment = "memo-b"
	a, err := chainplan.Lookup("ton")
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
		t.Fatalf("different memos must yield different occupancy: %s", o1[0].Identity)
	}
	if !strings.Contains(o1[0].Identity, "#memo:memo-a") {
		t.Fatalf("identity=%s", o1[0].Identity)
	}
}

func TestAssembleVerifyPreservesMemo(t *testing.T) {
	priv, plan := tonPlanWithMemo(t, "deposit-route-1")
	prepared, err := sdkton.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	_, plan2 := tonPlanWithMemo(t, "deposit-route-2")
	prepared2, err := sdkton.Prepare(plan2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(prepared.Inputs[0].Payload, prepared2.Inputs[0].Payload) {
		t.Fatal("different comments must yield different signing payloads")
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	boc, err := sdkton.Assemble(plan, []sdkton.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	if err := sdkton.VerifySigned(boc, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	bad := plan
	bad.Comment = "altered-after-sign"
	if err := sdkton.VerifySigned(boc, bad); err == nil {
		t.Fatal("expected VerifySigned fail on comment rewrite")
	}
}