package chainplan_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

func TestAxelarAndBabylonProfilesRecognizeOwnPrefixOnly(t *testing.T) {
	ax, err := chainplan.Lookup("axelar")
	if err != nil {
		t.Fatal(err)
	}
	if ax.Name() != "axelar" {
		t.Fatalf("name %s", ax.Name())
	}
	bb, err := chainplan.Lookup("babylon")
	if err != nil {
		t.Fatal(err)
	}
	if bb.Name() != "babylon" {
		t.Fatalf("name %s", bb.Name())
	}
	axelarPlan := []byte(`{"chainId":"axelar-testnet-lisbon-3","fromAddress":"axelar1px4rfdghcxqhlrdm7m7q99rf3npsz3evh7g35d","toAddress":"axelar1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq","amount":"1","signingPubKeyHex":"02aa"}`)
	if !ax.Recognize(axelarPlan) {
		t.Fatal("axelar1 plan must be recognized")
	}
	if bb.Recognize(axelarPlan) {
		t.Fatal("babylon adapter recognized axelar1")
	}
	bbnPlan := []byte(`{"chainId":"bbn-test-6","fromAddress":"bbn1px4rfdghcxqhlrdm7m7q99rf3npsz3evyw0gq4","toAddress":"bbn1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq","amount":"1","signingPubKeyHex":"02aa"}`)
	if !bb.Recognize(bbnPlan) {
		t.Fatal("bbn1 plan must be recognized")
	}
	if ax.Recognize(bbnPlan) {
		t.Fatal("axelar adapter recognized bbn1")
	}
	for _, from := range []string{
		"cosmos1px4rfdghcxqhlrdm7m7q99rf3npsz3evns7elv",
		"celestia1px4rfdghcxqhlrdm7m7q99rf3npsz3evz60f9p",
		"osmo1px4rfdghcxqhlrdm7m7q99rf3npsz3evmtdff7",
	} {
		body := []byte(`{"chainId":"x","fromAddress":"` + from + `","toAddress":"axelar1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq","amount":"1","signingPubKeyHex":"02aa"}`)
		if ax.Recognize(body) || bb.Recognize(body) {
			t.Fatalf("sidechain adapter recognized %s", from)
		}
	}
}

func TestCosmosAddressMapsAxelarAndBabylonWithoutHubFallback(t *testing.T) {
	a, err := chainplan.Lookup("cosmos")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString("04f22db686a59b338d7764867e9cbb0cdedbea06594197015f39df5e2b1357b81d387f5f75e7f703c97369f36e8ad8ffb29502d1948378e29946a31f6602deddd6")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := a.Address(pub, "axelar")
	if err != nil || addr != "axelar1px4rfdghcxqhlrdm7m7q99rf3npsz3evh7g35d" {
		t.Fatalf("axelar label: %s %v", addr, err)
	}
	addr, err = a.Address(pub, "axelar-dojo-1")
	if err != nil || !strings.HasPrefix(addr, "axelar1") {
		t.Fatalf("axelar live: %s %v", addr, err)
	}
	addr, err = a.Address(pub, "bbn-test-6")
	if err != nil || addr != "bbn1px4rfdghcxqhlrdm7m7q99rf3npsz3evyw0gq4" {
		t.Fatalf("bbn-test-6: %s %v", addr, err)
	}
	addr, err = a.Address(pub, "bbn-1")
	if err != nil || !strings.HasPrefix(addr, "bbn1") {
		t.Fatalf("bbn-1: %s %v", addr, err)
	}
	if addr, err = a.Address(pub, "bbn-test-5"); err == nil || strings.HasPrefix(addr, "cosmos1") || strings.HasPrefix(addr, "bbn1") {
		t.Fatalf("bbn-test-5 must not map, addr=%s err=%v", addr, err)
	}
	if addr, err = a.Address(pub, "not-a-chain"); err == nil || strings.HasPrefix(addr, "cosmos1") {
		t.Fatalf("unknown fell back, addr=%s err=%v", addr, err)
	}
	ax, err := chainplan.Lookup("axelar")
	if err != nil {
		t.Fatal(err)
	}
	if addr, err = ax.Address(pub, "cosmos"); err == nil || strings.HasPrefix(addr, "axelar1") || strings.HasPrefix(addr, "cosmos1") {
		t.Fatalf("axelar profile must refuse cosmos network, addr=%s err=%v", addr, err)
	}
	bb, err := chainplan.Lookup("babylon")
	if err != nil {
		t.Fatal(err)
	}
	addr, err = bb.Address(pub, "bbn-test-6")
	if err != nil || !strings.HasPrefix(addr, "bbn1") {
		t.Fatalf("babylon profile bbn-test-6: %s %v", addr, err)
	}
	if addr, err = bb.Address(pub, "bbn-test-5"); err == nil || strings.HasPrefix(addr, "bbn1") || strings.HasPrefix(addr, "cosmos1") {
		t.Fatalf("babylon profile must refuse bbn-test-5, addr=%s err=%v", addr, err)
	}
	body := []byte(`{"chainId":"bbn-test-6","fromAddress":"bbn1px4rfdghcxqhlrdm7m7q99rf3npsz3evyw0gq4","toAddress":"bbn1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq","amount":"1","memo":"w1","signingPubKeyHex":"02aa"}`)
	if err := bb.BindNetwork("bbn-test-6", "bbn-test-6", body); err != nil {
		t.Fatal(err)
	}
	if err := bb.BindNetwork("bbn-test-5", "", body); err == nil {
		t.Fatal("host network bbn-test-5 must be rejected")
	}
	obsolete := []byte(`{"chainId":"bbn-test-5","fromAddress":"bbn1px4rfdghcxqhlrdm7m7q99rf3npsz3evyw0gq4","memo":"w1"}`)
	if err := bb.BindNetwork("", "bbn-test-5", obsolete); err == nil || !strings.Contains(err.Error(), "bbn-test-5") {
		t.Fatalf("host chain id bbn-test-5 must be rejected, err=%v", err)
	}
}
