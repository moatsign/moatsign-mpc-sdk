package chainplan_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/btc"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
	"github.com/moatsign/moatsign-mpc-sdk/ltc"
	"github.com/moatsign/moatsign-mpc-sdk/solana"
	"github.com/moatsign/moatsign-mpc-sdk/sui"
	"github.com/moatsign/moatsign-mpc-sdk/xrp"
)

func TestOccupancyKeysFamilies(t *testing.T) {
	evmA, _ := chainplan.Lookup("evm")
	btcA, _ := chainplan.Lookup("btc")
	ltcA, _ := chainplan.Lookup("ltc")
	solA, _ := chainplan.Lookup("solana")
	suiA, _ := chainplan.Lookup("sui")

	evmBody, _ := json.Marshal(evm.TransferPlan{
		ChainID: "31337", From: "0x1111111111111111111111111111111111111111",
		To: "0x2", Gas: 21000, Kind: evm.KindEIP1559, Value: "1",
	})
	occs, err := evmA.OccupancyKeys(evmBody)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyEVMAccount {
		t.Fatalf("evm occupancy: %+v %v", occs, err)
	}
	if !strings.HasPrefix(occs[0].Identity, "0x") {
		t.Fatalf("evm identity: %s", occs[0].Identity)
	}

	btcBody, _ := json.Marshal(btc.TransferPlan{
		Network: btc.NetworkRegtest,
		Inputs: []btc.Input{
			{TxID: "AaBb", Vout: 0},
			{TxID: "CcDd", Vout: 1},
		},
		RecipientAddress: "bcrt1q", TargetSats: 1,
	})
	occs, err = btcA.OccupancyKeys(btcBody)
	if err != nil || len(occs) != 2 {
		t.Fatalf("btc occupancy: %+v %v", occs, err)
	}
	if occs[0].Identity != "aabb:0" || occs[1].Kind != chainplan.OccupancyBTCOutpoint {
		t.Fatalf("btc normalize: %+v", occs)
	}

	ltcBody, _ := json.Marshal(ltc.TransferPlan{
		Network: ltc.NetworkRegtest,
		Inputs:  []ltc.Input{{TxID: "EeFf", Vout: 2}},
		RecipientAddress: "rltc1q", TargetSats: 1,
	})
	occs, err = ltcA.OccupancyKeys(ltcBody)
	if err != nil || len(occs) != 1 || occs[0].Identity != "eeff:2" {
		t.Fatalf("ltc occupancy: %+v %v", occs, err)
	}

	solBody, _ := json.Marshal(solana.TransferPlan{
		RecentBlockhash: "11111111111111111111111111111111",
		FeePayerPubKey:  "FeePayer1111111111111111111111111",
		RecipientPubKey: "Recipient11111111111111111111111",
		Lamports:        1,
	})
	occs, err = solA.OccupancyKeys(solBody)
	if err != nil || len(occs) != 2 {
		t.Fatalf("solana fee+writable: %+v %v", occs, err)
	}

	suiBody, _ := json.Marshal(sui.TransferPlan{
		Network: "localnet", Sender: "0x" + strings.Repeat("a", 64),
		Recipient: "0x" + strings.Repeat("b", 64), Amount: "1", GasBudget: "1", GasPrice: "1",
		GasObjectID: "0x" + strings.Repeat("c", 64), GasVersion: "9", GasDigest: strings.Repeat("d", 64),
		SigningPubKeyHex: strings.Repeat("e", 64),
	})
	occs, err = suiA.OccupancyKeys(suiBody)
	if err != nil || len(occs) != 1 {
		t.Fatalf("sui occupancy: %+v %v", occs, err)
	}
	if strings.Contains(occs[0].Identity, "@") {
		t.Fatalf("sui must key by object id only, got %s", occs[0].Identity)
	}
	// Version change must yield the same occupancy identity.
	var plan2 sui.TransferPlan
	_ = json.Unmarshal(suiBody, &plan2)
	plan2.GasVersion = "99"
	body2, _ := json.Marshal(plan2)
	occs2, err := suiA.OccupancyKeys(body2)
	if err != nil || occs2[0].Identity != occs[0].Identity {
		t.Fatalf("sui version bypass: %v vs %v err=%v", occs, occs2, err)
	}

	tag := uint32(42)
	xrpA, _ := chainplan.Lookup("xrpl")
	xrpBody, _ := json.Marshal(xrp.PaymentPlan{
		Network: xrp.NetworkStandalone, Account: "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH",
		DestinationTag: &tag,
	})
	occs, err = xrpA.OccupancyKeys(xrpBody)
	if err != nil || len(occs) != 1 || !strings.Contains(occs[0].Identity, "destination_tag:42") {
		t.Fatalf("xrp occupancy: %+v %v", occs, err)
	}

	cosmosA, _ := chainplan.Lookup("cosmos")
	cosmosBody, _ := json.Marshal(cosmos.TransferPlan{
		ChainID: "local-cosmoshub", FromAddress: "cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a",
		Memo: "deposit-9",
	})
	occs, err = cosmosA.OccupancyKeys(cosmosBody)
	if err != nil || len(occs) != 1 || !strings.Contains(occs[0].Identity, "memo:deposit-9") {
		t.Fatalf("cosmos occupancy: %+v %v", occs, err)
	}
}

func TestAddressesEqualRules(t *testing.T) {
	evmA, _ := chainplan.Lookup("evm")
	btcA, _ := chainplan.Lookup("btc")
	solA, _ := chainplan.Lookup("solana")

	if !evmA.AddressesEqual("0xAbC", "0xabc", "anvil") {
		t.Fatal("evm case")
	}
	if !btcA.AddressesEqual("bcrt1qxy", "BCRT1QXY", "regtest") {
		t.Fatal("btc bech32 case")
	}
	if solA.AddressesEqual("Abc", "abc", "") {
		t.Fatal("solana must be case-sensitive")
	}
}

func TestEncodeOccupancyKeysAtomicSet(t *testing.T) {
	keys, err := chainplan.EncodeOccupancyKeys([]chainplan.Occupancy{
		{Kind: chainplan.OccupancyBTCOutpoint, Network: "regtest", Identity: "aa:0"},
		{Kind: chainplan.OccupancyBTCOutpoint, Network: "regtest", Identity: "bb:1"},
		{Kind: chainplan.OccupancyBTCOutpoint, Network: "regtest", Identity: "aa:0"}, // dedupe
	})
	if err != nil || len(keys) != 2 {
		t.Fatalf("encode: %d %v", len(keys), err)
	}
}
