package chainplan_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
	"github.com/moatsign/moatsign-mpc-sdk/xrp"
)

func TestSharedMemoOccupancyRejectAndDistinguish(t *testing.T) {
	xrpA, err := chainplan.Lookup("xrpl")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(xrp.PaymentPlan{
		Network: xrp.NetworkStandalone, Account: "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH",
	})
	if _, err := xrpA.OccupancyKeys(body); err == nil {
		t.Fatal("xrp occupancy must require destinationTag")
	}
	tag1, tag2 := uint32(1), uint32(2)
	b1, _ := json.Marshal(xrp.PaymentPlan{
		Network: xrp.NetworkStandalone, Account: "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH", DestinationTag: &tag1,
	})
	b2, _ := json.Marshal(xrp.PaymentPlan{
		Network: xrp.NetworkStandalone, Account: "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH", DestinationTag: &tag2,
	})
	o1, err := xrpA.OccupancyKeys(b1)
	if err != nil {
		t.Fatal(err)
	}
	o2, err := xrpA.OccupancyKeys(b2)
	if err != nil {
		t.Fatal(err)
	}
	if o1[0].Identity == o2[0].Identity {
		t.Fatal("tags must distinguish occupancy")
	}

	cosmosA, err := chainplan.Lookup("cosmos")
	if err != nil {
		t.Fatal(err)
	}
	cBody, _ := json.Marshal(cosmos.TransferPlan{
		ChainID: "local-cosmoshub", FromAddress: "cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a",
	})
	if _, err := cosmosA.OccupancyKeys(cBody); err == nil {
		t.Fatal("cosmos occupancy must require memo")
	}
	c1, _ := json.Marshal(cosmos.TransferPlan{
		ChainID: "local-cosmoshub", FromAddress: "cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a", Memo: "a",
	})
	c2, _ := json.Marshal(cosmos.TransferPlan{
		ChainID: "local-cosmoshub", FromAddress: "cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a", Memo: "b",
	})
	co1, err := cosmosA.OccupancyKeys(c1)
	if err != nil {
		t.Fatal(err)
	}
	co2, err := cosmosA.OccupancyKeys(c2)
	if err != nil {
		t.Fatal(err)
	}
	if co1[0].Identity == co2[0].Identity || !strings.Contains(co1[0].Identity, "memo:a") {
		t.Fatalf("cosmos occupancy: %v vs %v", co1, co2)
	}
}
