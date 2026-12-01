package chainplan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/btc"
	"github.com/moatsign/moatsign-mpc-sdk/ltc"
)

// Fail-closed BindNetwork checks (I2-C). Empty host / Contains hazards must reject.

func TestFailClosedUTXOEmptyHostRejected(t *testing.T) {
	btcBody, err := json.Marshal(btc.TransferPlan{
		Network: "regtest", Inputs: []btc.Input{{TxID: "aa", Vout: 0}},
		RecipientAddress: "bcrt1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", TargetSats: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := newBTCAdapter().BindNetwork("", "", btcBody); err == nil || !strings.Contains(err.Error(), "host network required") {
		t.Fatalf("btc empty host must fail-closed, got %v", err)
	}
	if err := newBTCAdapter().BindNetwork("regtest", "", btcBody); err != nil {
		t.Fatalf("btc matching host should pass: %v", err)
	}

	ltcBody, err := json.Marshal(ltc.TransferPlan{
		Network: "regtest", Inputs: []ltc.Input{{TxID: "bb", Vout: 1}},
		RecipientAddress: "rltc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", TargetSats: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := newLTCAdapter().BindNetwork("", "", ltcBody); err == nil || !strings.Contains(err.Error(), "host network required") {
		t.Fatalf("ltc empty host must fail-closed, got %v", err)
	}
}

func TestFailClosedUTXORejectsNotMainnetContainsHazard(t *testing.T) {
	if err := matchUTXONetwork("btc", "not-mainnet", "mainnet"); err == nil {
		t.Fatal("not-mainnet must not match mainnet after Contains removal")
	}
	if err := matchUTXONetwork("btc", "btc-regtest", "regtest"); err != nil {
		t.Fatalf("alias btc-regtest≈regtest should still pass: %v", err)
	}
}

func TestFailClosedCardanoEmptyHostRejected(t *testing.T) {
	if _, err := normalizeCardanoNetwork(""); err == nil || !strings.Contains(err.Error(), "host network required") {
		t.Fatalf("cardano empty host must fail-closed, got %v", err)
	}
	net, err := normalizeCardanoNetwork("preprod")
	if err != nil || net.Name != "preprod" {
		t.Fatalf("preprod still required: %+v %v", net, err)
	}
}

func TestTonBindNetworkRemainsNoop(t *testing.T) {
	if err := (tonAdapter{}).BindNetwork("", "", nil); err != nil {
		t.Fatalf("ton BindNetwork stays noop: %v", err)
	}
}

func TestFailClosedEVMEmptyChainID(t *testing.T) {
	body, err := json.Marshal(map[string]any{
		"chainId": "31337", "from": "0x0000000000000000000000000000000000000001",
		"to": "0x0000000000000000000000000000000000000002", "value": "1", "nonce": "0",
		"gasLimit": "21000", "maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := (evmAdapter{}).BindNetwork("anvil", "", body); err == nil {
		t.Fatal("evm empty hostChainID must fail")
	}
}
