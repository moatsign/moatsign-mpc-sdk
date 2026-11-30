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
	if HRPFromNetwork("") != Bech32HRP || HRPFromNetwork("cosmos") != Bech32HRP {
		t.Fatal("default HRP")
	}
	if HRPFromNetwork("celestia") != Bech32HRPCelestia {
		t.Fatal("celestia HRP")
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
