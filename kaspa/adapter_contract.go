package kaspa

import "fmt"

// AdapterCode identifies the Kaspa adapter.
const AdapterCode = "kaspa_v1"

// CursorKindDAAScore identifies virtual DAA score cursors.
// A DAA score must not be interpreted as a Bitcoin block height.
const CursorKindDAAScore = "daa_score"

// AddressEncodingBech32 identifies Kaspa address encoding.
const AddressEncodingBech32 = "kaspa_bech32"

// PlanSchemeUTXO identifies Kaspa native UTXO plans.
const PlanSchemeUTXO = "kaspa_utxo_v1"

// TransactionScheme identifies the Kaspa UTXO transaction family.
const TransactionScheme = "kaspa_utxo"

// LocatorKindOutpoint identifies a transaction ID and output index.
const LocatorKindOutpoint = "kaspa_outpoint"

// ActualFeeSompi subtracts output value from input value, rejecting invalid totals.
// Inputs must describe the final transaction; a mass budget is not an actual fee measurement.
func ActualFeeSompi(inputSompi, outputSompi int64) (int64, error) {
	if inputSompi < 0 || outputSompi < 0 || outputSompi > inputSompi {
		return 0, fmt.Errorf("kaspa: invalid transaction amounts")
	}
	return inputSompi - outputSompi, nil
}
