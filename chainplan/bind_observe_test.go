package chainplan

import (
	"encoding/json"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/btc"
	"github.com/moatsign/moatsign-mpc-sdk/ltc"
)

// Observation-period tests for BindNetwork empty-host / Contains behavior.
// These lock current (permissive) semantics so a future fail-closed change is loud.
// Do not tighten production BindNetwork here — see optimization-backlog.md I2-C.

func TestObserveUTXOEmptyHostCurrentlySucceeds(t *testing.T) {
	btcBody, err := json.Marshal(btc.TransferPlan{
		Network: "regtest", Inputs: []btc.Input{{TxID: "aa", Vout: 0}},
		RecipientAddress: "bcrt1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", TargetSats: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := newBTCAdapter().BindNetwork("", "", btcBody); err != nil {
		t.Fatalf("empty hostNetwork currently allowed for btc: %v", err)
	}

	ltcBody, err := json.Marshal(ltc.TransferPlan{
		Network: "regtest", Inputs: []ltc.Input{{TxID: "bb", Vout: 1}},
		RecipientAddress: "rltc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", TargetSats: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := newLTCAdapter().BindNetwork("", "", ltcBody); err != nil {
		t.Fatalf("empty hostNetwork currently allowed for ltc: %v", err)
	}
}

func TestObserveUTXOContainsFalsePositiveNotMainnet(t *testing.T) {
	// Historical Contains matching: host "not-mainnet" contains plan "mainnet".
	if err := matchUTXONetwork("btc", "not-mainnet", "mainnet"); err != nil {
		t.Fatalf("current Contains semantics allow not-mainnet≈mainnet; got %v", err)
	}
}

func TestObserveCardanoEmptyHostNormalizesPreprod(t *testing.T) {
	net, err := normalizeCardanoNetwork("")
	if err != nil {
		t.Fatal(err)
	}
	if net.Name != "preprod" || net.NetworkID != 0 {
		t.Fatalf("empty cardano host currently defaults to preprod, got %+v", net)
	}
}

func TestObserveTonBindNetworkNoop(t *testing.T) {
	if err := (tonAdapter{}).BindNetwork("", "", nil); err != nil {
		t.Fatalf("ton BindNetwork is noop; got %v", err)
	}
}

func TestObserveEVMEmptyChainIDAlreadyFailClosed(t *testing.T) {
	body, err := json.Marshal(map[string]any{
		"chainId": "31337", "from": "0x0000000000000000000000000000000000000001",
		"to": "0x0000000000000000000000000000000000000002", "value": "1", "nonce": "0",
		"gasLimit": "21000", "maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := (evmAdapter{}).BindNetwork("anvil", "", body); err == nil {
		t.Fatal("evm empty hostChainID must already fail (P1)")
	}
}
