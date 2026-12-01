package chainplan

import (
	"fmt"
	"strings"
)

// matchUTXONetwork compares host and plan network labels for UTXO-like families.
// Empty either side currently succeeds (historical BindNetwork callers); prefer
// passing explicit labels. Substring Contains matching is intentional for
// labels like "btc-regtest" vs "regtest" but is imperfect (e.g. "not-mainnet").
func matchUTXONetwork(family, hostNetwork, planNetwork string) error {

	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" || planNetwork == "" {
		return nil
	}
	if hostNetwork == planNetwork {
		return nil
	}
	// Allow host labels like "btc-regtest" / "bitcoin_regtest" to match plan "regtest".
	if strings.Contains(hostNetwork, planNetwork) || strings.Contains(planNetwork, hostNetwork) {
		return nil
	}
	aliases := map[string]string{
		"bitcoin": "mainnet", "btc": "mainnet",
		"bitcoin_testnet": "testnet", "btc_testnet": "testnet",
		"bitcoin_regtest": "regtest", "btc_regtest": "regtest",
		"litecoin": "mainnet", "ltc": "mainnet",
		"litecoin_testnet": "testnet", "ltc_testnet": "testnet",
		"litecoin_regtest": "regtest", "ltc_regtest": "regtest",
		"dash": "mainnet", "dash_mainnet": "mainnet",
		"dash_testnet": "testnet", "dash_regtest": "regtest",
		"bitcoincash": "mainnet", "bch": "mainnet", "bch_mainnet": "mainnet",
		"bitcoincash_testnet": "testnet", "bch_testnet": "testnet",
		"bitcoincash_regtest": "regtest", "bch_regtest": "regtest",
		"dogecoin": "mainnet", "doge": "mainnet", "doge_mainnet": "mainnet",
		"dogecoin_testnet": "testnet", "doge_testnet": "testnet",
		"dogecoin_regtest": "regtest", "doge_regtest": "regtest",
		"kaspa": "mainnet", "kaspa_mainnet": "mainnet",
		"kaspa_testnet": "testnet", "kaspa_tn10": "testnet", "kaspa_testnet_10": "testnet", "kaspatest": "testnet",
		"ckb": "mainnet", "ckb_mainnet": "mainnet",
		"ckb_pudge": "pudge", "ckb_testnet": "pudge", "pudge": "pudge", "ckt": "pudge",
	}
	if aliases[hostNetwork] == planNetwork || aliases[planNetwork] == hostNetwork {
		return nil
	}
	return fmt.Errorf("%s: network mismatch plan %q host %q", family, planNetwork, hostNetwork)
}
