package hedera_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

func TestOccupancyKeysDistinguishMemos(t *testing.T) {
	_, plan1 := testPlan(t)
	plan2 := plan1
	plan2.Memo = "other-route"
	a, err := chainplan.Lookup("hedera")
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
	if o1[0].Kind != chainplan.OccupancyHederaAccount {
		t.Fatalf("kind %s", o1[0].Kind)
	}
	if o1[0].Identity == o2[0].Identity {
		t.Fatal("different memos must distinguish occupancy")
	}
	if !strings.Contains(o1[0].Identity, "#memo:dec-e.memo_1") {
		t.Fatalf("identity=%s", o1[0].Identity)
	}
	if !a.Recognize(b1) {
		t.Fatal("testnet plan must be recognized")
	}
	if err := a.BindNetwork("hedera-mainnet", "", b1); err == nil {
		t.Fatal("mainnet host must not bind a testnet plan")
	}
	if err := a.BindNetwork("hedera", "", b1); err != nil {
		t.Fatal(err)
	}
	if err := a.BindNetwork("nenv_hedera_testnet_test", "", b1); err != nil {
		t.Fatal(err)
	}
	mainnet := plan1
	mainnet.Network = "hedera-mainnet"
	bm, _ := json.Marshal(mainnet)
	if !a.Recognize(bm) {
		t.Fatal("mainnet plan must be recognized")
	}
	if err := a.BindNetwork("hedera-mainnet", "", bm); err != nil {
		t.Fatal(err)
	}
	if err := a.BindNetwork("hedera_mainnet", "", bm); err != nil {
		t.Fatal(err)
	}
	if err := a.BindNetwork("hedera-testnet", "", bm); err == nil {
		t.Fatal("testnet host must not bind a mainnet plan")
	}
}
