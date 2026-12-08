package chainplan_test

import (
	"encoding/json"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/btc"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
	"github.com/moatsign/moatsign-mpc-sdk/solana"
)

func TestLookupProfiles(t *testing.T) {
	cases := []struct {
		profile, name, algo, scheme string
	}{
		{"evm", "evm", chainplan.AlgorithmECDSA, chainplan.SchemeSecp256k1},
		{"bitcoin", "btc", chainplan.AlgorithmECDSA, chainplan.SchemeSecp256k1},
		{"solana", "solana", chainplan.AlgorithmFrost, chainplan.SchemeEd25519},
		{"ltc", "ltc", chainplan.AlgorithmECDSA, chainplan.SchemeSecp256k1},
		{"tron", "tron", chainplan.AlgorithmECDSA, chainplan.SchemeSecp256k1},
		{"xrp", "xrp", chainplan.AlgorithmECDSA, chainplan.SchemeSecp256k1},
		{"xrpl", "xrp", chainplan.AlgorithmECDSA, chainplan.SchemeSecp256k1},
		{"cosmos", "cosmos", chainplan.AlgorithmECDSA, chainplan.SchemeSecp256k1},
		{"ton", "ton", chainplan.AlgorithmFrost, chainplan.SchemeEd25519},
		{"sui", "sui", chainplan.AlgorithmFrost, chainplan.SchemeEd25519},
		{"aptos", "aptos", chainplan.AlgorithmFrost, chainplan.SchemeEd25519},
		{"movement", "movement", chainplan.AlgorithmFrost, chainplan.SchemeEd25519},
		{"near", "near", chainplan.AlgorithmFrost, chainplan.SchemeEd25519},
		{"cardano", "cardano", chainplan.AlgorithmCardanoIcarus, chainplan.SchemeEd25519},
		{"cardano_icarus", "cardano", chainplan.AlgorithmCardanoIcarus, chainplan.SchemeEd25519},
		{"hedera", "hedera", chainplan.AlgorithmFrost, chainplan.SchemeEd25519},
	}
	for _, tc := range cases {
		a, err := chainplan.Lookup(tc.profile)
		if err != nil {
			t.Fatalf("%s: %v", tc.profile, err)
		}
		if a.Name() != tc.name || a.Algorithm() != tc.algo || a.Scheme() != tc.scheme {
			t.Fatalf("%s: got name=%s algo=%s scheme=%s", tc.profile, a.Name(), a.Algorithm(), a.Scheme())
		}
	}
}

func TestRecognizeDispatch(t *testing.T) {
	evmBody, _ := json.Marshal(evm.TransferPlan{
		ChainID: "31337", From: "0x1", To: "0x2", Gas: 21000, Kind: evm.KindEIP1559, Value: "1",
	})
	btcBody, _ := json.Marshal(btc.TransferPlan{
		Network: btc.NetworkRegtest, Inputs: []btc.Input{{TxID: "aa", ValueSats: 1}},
		RecipientAddress: "bcrt1q", TargetSats: 1,
	})
	solBody, _ := json.Marshal(solana.TransferPlan{
		RecentBlockhash: "11111111111111111111111111111111",
		FeePayerPubKey:  "11111111111111111111111111111111",
		RecipientPubKey: "11111111111111111111111111111112",
		Lamports:        1,
	})

	evmA, _ := chainplan.Lookup("evm")
	btcA, _ := chainplan.Lookup("btc")
	solA, _ := chainplan.Lookup("solana")

	if !evmA.Recognize(evmBody) || evmA.Recognize(btcBody) || evmA.Recognize(solBody) {
		t.Fatal("evm recognize mismatch")
	}
	if !btcA.Recognize(btcBody) || btcA.Recognize(evmBody) || btcA.Recognize(solBody) {
		t.Fatal("btc recognize mismatch")
	}
	if !solA.Recognize(solBody) || solA.Recognize(evmBody) || solA.Recognize(btcBody) {
		t.Fatal("solana recognize mismatch")
	}
}

func TestAllRegistered(t *testing.T) {
	all := chainplan.Default().All()
	if len(all) != 27 {
		t.Fatalf("want 27 adapters, got %d", len(all))
	}
	for _, want := range []string{"dash", "bch", "doge", "kaspa", "ckb", "filecoin", "conflux_core", "celestia", "osmosis", "axelar", "babylon", "aptos", "movement", "near", "cardano", "hedera"} {
		if _, err := chainplan.Lookup(want); err != nil {
			t.Fatalf("lookup %s: %v", want, err)
		}
	}
}
