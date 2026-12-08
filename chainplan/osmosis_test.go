package chainplan_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

func TestOsmosisProfileRecognizesOsmoOnly(t *testing.T) {
	a, err := chainplan.Lookup("osmosis")
	if err != nil {
		t.Fatal(err)
	}
	if a.Name() != "osmosis" {
		t.Fatalf("name %s", a.Name())
	}
	osmo := []byte(`{"chainId":"osmo-test-5","fromAddress":"osmo1px4rfdghcxqhlrdm7m7q99rf3npsz3evmtdff7","toAddress":"osmo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmcn030","amount":"1","signingPubKeyHex":"02aa"}`)
	if !a.Recognize(osmo) {
		t.Fatal("osmo1 plan must be recognized")
	}
	for _, from := range []string{
		"cosmos1px4rfdghcxqhlrdm7m7q99rf3npsz3evns7elv",
		"celestia1px4rfdghcxqhlrdm7m7q99rf3npsz3evz60f9p",
	} {
		body := []byte(`{"chainId":"x","fromAddress":"` + from + `","toAddress":"osmo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmcn030","amount":"1","signingPubKeyHex":"02aa"}`)
		if a.Recognize(body) {
			t.Fatalf("osmosis adapter recognized %s", from)
		}
	}
}

func TestCosmosAddressUnknownNetworkFailClosed(t *testing.T) {
	a, err := chainplan.Lookup("cosmos")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString("04f22db686a59b338d7764867e9cbb0cdedbea06594197015f39df5e2b1357b81d387f5f75e7f703c97369f36e8ad8ffb29502d1948378e29946a31f6602deddd6")
	if err != nil {
		t.Fatal(err)
	}
	if addr, err := a.Address(pub, "not-a-chain"); err == nil || strings.HasPrefix(addr, "cosmos1") {
		t.Fatalf("unknown network fell back, addr=%s err=%v", addr, err)
	}
	addr, err := a.Address(pub, "osmosis")
	if err != nil || addr != "osmo1px4rfdghcxqhlrdm7m7q99rf3npsz3evmtdff7" {
		t.Fatalf("osmosis label: %s %v", addr, err)
	}
	addr, err = a.Address(pub, "cosmos")
	if err != nil || !strings.HasPrefix(addr, "cosmos1") {
		t.Fatalf("hub: %s %v", addr, err)
	}
	addr, err = a.Address(pub, "celestia")
	if err != nil || !strings.HasPrefix(addr, "celestia1") {
		t.Fatalf("celestia: %s %v", addr, err)
	}
}
