package chainplan_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
)

type hubEVMNet struct {
	Code          string `json:"code"`
	EVMChainID    int    `json:"evm_chain_id"`
	EVMChainIDStr string `json:"evm_chain_id_str"`
}

type hubEVMFile struct {
	Count     int         `json:"count"`
	Networks  []hubEVMNet `json:"networks"`
}

func loadHubEVMNetworks(t *testing.T) []hubEVMNet {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(thisFile), "..", "evm", "testdata", "hub_evm_networks.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read hub evm networks: %v (run 07 tools/generate_evm_network_registry.py)", err)
	}
	var f hubEVMFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Count == 0 || len(f.Networks) != f.Count {
		t.Fatalf("bad registry count=%d len=%d", f.Count, len(f.Networks))
	}
	for _, n := range f.Networks {
		if n.Code == "scroll" {
			t.Fatal("scroll must not appear in Hub EVM registry")
		}
		if n.EVMChainIDStr == "" {
			n.EVMChainIDStr = strconv.Itoa(n.EVMChainID)
		}
	}
	return f.Networks
}

func TestEVMAddressIdenticalAcrossAllHubNetworks(t *testing.T) {
	nets := loadHubEVMNetworks(t)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := crypto.FromECDSAPub(&key.PublicKey)
	a, err := chainplan.Lookup("evm")
	if err != nil {
		t.Fatal(err)
	}
	want, err := a.Address(pub, "ethereum")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(want, "0x") || len(want) != 42 {
		t.Fatalf("want evm_hex, got %s", want)
	}
	for _, n := range nets {
		got, err := a.Address(pub, n.Code)
		if err != nil {
			t.Fatalf("%s: %v", n.Code, err)
		}
		if got != want {
			t.Fatalf("%s: address %s want %s (L1 same-pubkey rule)", n.Code, got, want)
		}
	}
}

func TestEVMBindNetworkRejectsWrongChainIDForAllHubNetworks(t *testing.T) {
	nets := loadHubEVMNetworks(t)
	a, err := chainplan.Lookup("evm")
	if err != nil {
		t.Fatal(err)
	}
	from := "0x2222222222222222222222222222222222222222"
	to := "0x1111111111111111111111111111111111111111"
	for _, n := range nets {
		plan := evm.TransferPlan{
			Kind: evm.KindEIP1559, PlanKind: evm.PlanKindNative,
			ChainID: n.EVMChainIDStr, From: from, To: to,
			Value: "1", Nonce: 0, Gas: 21000,
			MaxFeePerGas: "1000000000", MaxPriorityFeePerGas: "1000000000",
		}
		body, _ := json.Marshal(plan)
		if err := a.BindNetwork(n.Code, n.EVMChainIDStr, body); err != nil {
			t.Fatalf("%s correct bind: %v", n.Code, err)
		}
		// Wrong host chain id must reject.
		wrong := "999999"
		if wrong == n.EVMChainIDStr {
			wrong = "1"
			if n.EVMChainIDStr == "1" {
				wrong = "8453"
			}
		}
		if err := a.BindNetwork(n.Code, wrong, body); err == nil {
			t.Fatalf("%s: expected BindNetwork reject for hostChainID=%s plan=%s", n.Code, wrong, n.EVMChainIDStr)
		} else if !strings.Contains(err.Error(), "chain id mismatch") {
			t.Fatalf("%s: want chain id mismatch, got %v", n.Code, err)
		}
	}
}

func TestEVMBindNetworkRequiresHostChainID(t *testing.T) {
	a, err := chainplan.Lookup("evm")
	if err != nil {
		t.Fatal(err)
	}
	plan := evm.TransferPlan{
		Kind: evm.KindEIP1559, PlanKind: evm.PlanKindNative,
		ChainID: "31337", From: "0x2222222222222222222222222222222222222222",
		To: "0x1111111111111111111111111111111111111111",
		Value: "1", Gas: 21000, MaxFeePerGas: "1", MaxPriorityFeePerGas: "1",
	}
	body, _ := json.Marshal(plan)
	if err := a.BindNetwork("anvil", "", body); err == nil {
		t.Fatal("empty host chain id must fail")
	}
}

func TestEVMAdapterVerifySignedRejectsSubstituteTx(t *testing.T) {
	a, err := chainplan.Lookup("evm")
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()
	toA := "0x1111111111111111111111111111111111111111"
	toB := "0x2222222222222222222222222222222222222222"
	planA := evm.TransferPlan{
		Kind: evm.KindEIP1559, PlanKind: evm.PlanKindNative,
		ChainID: "31337", From: from, To: toA, Value: "1000000000000000000",
		Nonce: 3, Gas: 21000, MaxFeePerGas: "2000000000", MaxPriorityFeePerGas: "1000000000",
	}
	planB := planA
	planB.To = toB
	bodyA, _ := json.Marshal(planA)
	prepB, err := evm.Prepare(planB)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.Sign(prepB.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	rawB, err := evm.Assemble(planB, []evm.Signature{{InputID: evm.NativeInputID, Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifySigned(rawB, bodyA); err == nil {
		t.Fatal("adapter VerifySigned accepted substitute recipient")
	}
}

func TestEVMOccupancyKeysIncludeChainID(t *testing.T) {
	a, err := chainplan.Lookup("evm")
	if err != nil {
		t.Fatal(err)
	}
	plan := evm.TransferPlan{
		Kind: evm.KindEIP1559, PlanKind: evm.PlanKindNative,
		ChainID: "8453", From: "0x2222222222222222222222222222222222222222",
		To: "0x1111111111111111111111111111111111111111",
		Value: "1", Gas: 21000, MaxFeePerGas: "1", MaxPriorityFeePerGas: "1",
	}
	body, _ := json.Marshal(plan)
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 {
		t.Fatalf("occs=%v err=%v", occs, err)
	}
	if occs[0].Kind != chainplan.OccupancyEVMAccount || occs[0].Network != "8453" {
		t.Fatalf("occupancy=%+v", occs[0])
	}
	plan2 := plan
	plan2.ChainID = "1"
	body2, _ := json.Marshal(plan2)
	occs2, _ := a.OccupancyKeys(body2)
	if occs[0].Identity != occs2[0].Identity {
		t.Fatal("same from should share identity; network separates via Occupancy.Network")
	}
	if occs[0].Network == occs2[0].Network {
		t.Fatal("different chainId must change occupancy Network")
	}
}
