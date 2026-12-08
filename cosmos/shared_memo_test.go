package cosmos

import (
	"strings"
	"testing"
)

func TestPrepareRejectsMissingMemo(t *testing.T) {
	_, plan := testPlan(t)
	plan.Memo = ""
	if _, err := Prepare(plan); err == nil || !strings.Contains(err.Error(), "memo required") {
		t.Fatalf("want memo required, got %v", err)
	}
}

func TestHRPFromNetworkAndAddress(t *testing.T) {
	for _, label := range []string{
		"", "cosmos", "hub", "mainnet", "cosmoshub", "local-cosmoshub",
		"nenv_cosmos_provider_test", "nenv_cosmos_mainnet_live", "provider", "cosmos_provider",
	} {
		hrp, err := HRPFromNetwork(label)
		if err != nil || hrp != Bech32HRP {
			t.Fatalf("hub label %q: hrp=%q err=%v", label, hrp, err)
		}
	}
	for _, label := range []string{"celestia", "mocha", "arabica"} {
		hrp, err := HRPFromNetwork(label)
		if err != nil || hrp != Bech32HRPCelestia {
			t.Fatalf("celestia label %q: hrp=%q err=%v", label, hrp, err)
		}
	}
	for _, label := range []string{"osmosis", "osmo", "osmo-test-5", "osmosis-1"} {
		hrp, err := HRPFromNetwork(label)
		if err != nil || hrp != Bech32HRPOsmosis {
			t.Fatalf("osmosis label %q: hrp=%q err=%v", label, hrp, err)
		}
	}
	for _, label := range []string{"axelar", "axelar-testnet-lisbon-3", "axelar-dojo-1"} {
		hrp, err := HRPFromNetwork(label)
		if err != nil || hrp != Bech32HRPAxelar {
			t.Fatalf("axelar label %q: hrp=%q err=%v", label, hrp, err)
		}
	}
	for _, label := range []string{"babylon", "bbn", "bbn-test-6", "bbn-1", "nenv_babylon_testnet_test", "nenv_babylon_mainnet_live"} {
		hrp, err := HRPFromNetwork(label)
		if err != nil || hrp != Bech32HRPBabylon {
			t.Fatalf("babylon label %q: hrp=%q err=%v", label, hrp, err)
		}
	}
	hrp, err := HRPFromNetwork("hrp:osmo")
	if err != nil || hrp != "osmo" {
		t.Fatalf("explicit hrp: %q err=%v", hrp, err)
	}
	if _, err := HRPFromNetwork("hrp:"); err == nil {
		t.Fatal("empty explicit hrp must fail")
	}
	for _, label := range []string{"not-a-chain", "bbn-test-5", "juno", "mocha-4"} {
		hrp, err := HRPFromNetwork(label)
		if err == nil || hrp == Bech32HRP {
			t.Fatalf("unknown %q must not fall back to cosmos, hrp=%q err=%v", label, hrp, err)
		}
	}
	_, plan := testPlan(t)
	comp, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	cosmosAddr, err := AccAddressFromCompressedHRP(Bech32HRP, comp)
	if err != nil {
		t.Fatal(err)
	}
	celestiaAddr, err := AccAddressFromCompressedHRP(Bech32HRPCelestia, comp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cosmosAddr, "cosmos1") || !strings.HasPrefix(celestiaAddr, "celestia1") {
		t.Fatalf("cosmos=%s celestia=%s", cosmosAddr, celestiaAddr)
	}
	if _, err := DecodeAccAddressHRP(celestiaAddr, Bech32HRPCelestia); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAccAddressHRP(celestiaAddr, Bech32HRP); err == nil {
		t.Fatal("expected HRP mismatch")
	}
}
