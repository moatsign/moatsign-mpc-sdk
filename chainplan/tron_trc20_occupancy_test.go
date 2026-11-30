package chainplan_test

import (
	"encoding/json"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
)

func TestTronTRC20OccupancySameAsNativeAccount(t *testing.T) {
	a, err := chainplan.Lookup("tron")
	if err != nil {
		t.Fatal(err)
	}
	owner := "TPL66VK2gCXNCD7EJg9pgJRfqcRazjhUZY"
	to := "TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj"
	contract := "TCzQCHgrFyhCGrbAFwRKhEoqqBo98pvECx"
	trcBody, _ := json.Marshal(tron.TransferPlan{
		Network: "nile", PlanKind: tron.PlanKindTRC20Transfer,
		OwnerAddress: owner, ToAddress: to, ContractAddress: contract,
		AmountSun: "1", FeeLimitSun: "25000000",
		RefBlockBytes: "00ab", RefBlockNum: "171", RefBlockHash: "1122334455667788",
		ExpirationMS: "1800000000000",
	})
	nativeBody, _ := json.Marshal(tron.TransferPlan{
		Network: "nile", OwnerAddress: owner, ToAddress: to, AmountSun: "1",
		RefBlockBytes: "00ab", RefBlockNum: "171", RefBlockHash: "1122334455667788",
		ExpirationMS: "1800000000000",
	})
	o1, err := a.OccupancyKeys(trcBody)
	if err != nil {
		t.Fatal(err)
	}
	o2, err := a.OccupancyKeys(nativeBody)
	if err != nil {
		t.Fatal(err)
	}
	if len(o1) != 1 || o1[0].Kind != chainplan.OccupancyTRONAccount || o1[0].Identity != owner {
		t.Fatalf("trc20 occupancy %+v", o1)
	}
	if o1[0].Network != "nile" {
		t.Fatalf("network %q", o1[0].Network)
	}
	if o1[0].Kind != o2[0].Kind || o1[0].Identity != o2[0].Identity || o1[0].Network != o2[0].Network {
		t.Fatalf("TRC20 occupancy must match native account model: trc=%+v native=%+v", o1, o2)
	}
	if err := a.BindNetwork("nile", "", trcBody); err != nil {
		t.Fatalf("BindNetwork: %v", err)
	}
	if err := a.BindNetwork("mainnet", "", trcBody); err == nil {
		t.Fatal("expected BindNetwork reject on network mismatch")
	}
}
