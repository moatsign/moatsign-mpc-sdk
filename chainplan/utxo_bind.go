package chainplan

import (
	"fmt"
	"strings"
)

// matchUTXONetwork compares host and plan network labels for UTXO-like families.
// Both sides are required (fail-closed). Matching is exact or via known aliases;
// substring Contains is intentionally not used (avoids "not-mainnet"≈"mainnet").
func matchUTXONetwork(family, hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" {
		return fmt.Errorf("%s: host network required", family)
	}
	if planNetwork == "" {
		return fmt.Errorf("%s: plan network required", family)
	}
	if hostNetwork == planNetwork {
		return nil
	}
	aliases := map[string]string{
		"bitcoin": "mainnet", "btc": "mainnet",
		"bitcoin_testnet": "testnet", "btc_testnet": "testnet", "btc-testnet": "testnet",
		"bitcoin_regtest": "regtest", "btc_regtest": "regtest", "btc-regtest": "regtest",
		"litecoin": "mainnet", "ltc": "mainnet",
		"litecoin_testnet": "testnet", "ltc_testnet": "testnet", "ltc-testnet": "testnet",
		"litecoin_regtest": "regtest", "ltc_regtest": "regtest", "ltc-regtest": "regtest",
		"dash": "mainnet", "dash_mainnet": "mainnet", "dash-mainnet": "mainnet",
		"dash_testnet": "testnet", "dash-testnet": "testnet", "dash_regtest": "regtest", "dash-regtest": "regtest",
		"bitcoincash": "mainnet", "bch": "mainnet", "bch_mainnet": "mainnet", "bch-mainnet": "mainnet",
		"bitcoincash_testnet": "testnet", "bch_testnet": "testnet", "bch-testnet": "testnet",
		"bitcoincash_regtest": "regtest", "bch_regtest": "regtest", "bch-regtest": "regtest",
		"dogecoin": "mainnet", "doge": "mainnet", "doge_mainnet": "mainnet", "doge-mainnet": "mainnet",
		"dogecoin_testnet": "testnet", "doge_testnet": "testnet", "doge-testnet": "testnet",
		"dogecoin_regtest": "regtest", "doge_regtest": "regtest", "doge-regtest": "regtest",
		"kaspa": "mainnet", "kaspa_mainnet": "mainnet", "kaspa-mainnet": "mainnet",
		"kaspa_testnet": "testnet", "kaspa-testnet": "testnet", "kaspa_tn10": "testnet", "kaspa_testnet_10": "testnet", "kaspatest": "testnet",
		"ckb": "mainnet", "ckb_mainnet": "mainnet", "ckb-mainnet": "mainnet",
		"ckb_pudge": "pudge", "ckb-pudge": "pudge", "ckb_testnet": "pudge", "ckb-testnet": "pudge", "pudge": "pudge", "ckt": "pudge",
	}
	if aliases[hostNetwork] == planNetwork || aliases[planNetwork] == hostNetwork {
		return nil
	}
	if aliases[hostNetwork] != "" && aliases[hostNetwork] == aliases[planNetwork] {
		return nil
	}
	return fmt.Errorf("%s: network mismatch plan %q host %q", family, planNetwork, hostNetwork)
}
