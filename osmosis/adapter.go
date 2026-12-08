package osmosis

import (
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
)

const (
	Bech32HRP        = cosmos.Bech32HRPOsmosis
	NativeDenomUOSMO = "uosmo"
	DefaultChainID   = "osmo-test-5"

	SchemeSecp256k1 = cosmos.SchemeSecp256k1
	PayloadDigest   = cosmos.PayloadDigest
	NativeInputID   = cosmos.NativeInputID
)

// TransferPlan freezes an Osmosis bank MsgSend (SIGN_MODE_DIRECT, memo required).
type TransferPlan = cosmos.TransferPlan

// Prepared is the Prepare result.
type Prepared = cosmos.Prepared

// Signature binds a 65-byte eth-style recoverable signature.
type Signature = cosmos.Signature

// SigningInput is re-exported for callers that inspect Prepare inputs.
type SigningInput = cosmos.SigningInput

// ValidatePlan checks osmo1 addresses, uosmo denom, and shared_memo.
func ValidatePlan(plan TransferPlan) error {
	if err := cosmos.ValidatePlanFor(plan, Bech32HRP, NativeDenomUOSMO); err != nil {
		return fmt.Errorf("osmosis: %w", err)
	}
	return nil
}

// Prepare validates and returns the SignDoc digest.
// It calls cosmos.PrepareFor(osmo, uosmo) and never cosmos.Prepare (uatom/cosmos).
func Prepare(plan TransferPlan) (Prepared, error) {
	prepared, err := cosmos.PrepareFor(plan, Bech32HRP, NativeDenomUOSMO)
	if err != nil {
		return Prepared{}, fmt.Errorf("osmosis: %w", err)
	}
	return prepared, nil
}

// Assemble attaches the signature and returns TxRaw bytes.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	raw, err := cosmos.AssembleFor(plan, Bech32HRP, NativeDenomUOSMO, signatures)
	if err != nil {
		return nil, fmt.Errorf("osmosis: %w", err)
	}
	return raw, nil
}

// VerifySigned checks TxRaw against the frozen plan (memo preserved).
func VerifySigned(rawTx []byte, plan TransferPlan) error {
	if err := cosmos.VerifySignedFor(rawTx, plan, Bech32HRP, NativeDenomUOSMO); err != nil {
		return fmt.Errorf("osmosis: %w", err)
	}
	return nil
}

// TxHash returns the Tendermint tx hash hex.
func TxHash(rawTx []byte) (string, error) {
	return cosmos.TxHash(rawTx)
}

// AccAddressFromUncompressed derives an osmo1… address.
func AccAddressFromUncompressed(uncompressed []byte) (string, error) {
	return cosmos.AccAddressFromUncompressedHRP(Bech32HRP, uncompressed)
}

// AccAddressFromCompressed derives an osmo1… address from a compressed key.
func AccAddressFromCompressed(compressed []byte) (string, error) {
	return cosmos.AccAddressFromCompressedHRP(Bech32HRP, compressed)
}

// AddressFromUncompressed maps network labels to HRP (default osmo).
// cosmos / celestia / unknown labels are rejected so this profile cannot emit cosmos1.
func AddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	hrp := HRPFromNetwork(network)
	if hrp != Bech32HRP {
		return "", fmt.Errorf("osmosis: network %q maps to hrp %q, want %s (refuse cosmos1/celestia1/unknown)", network, hrp, Bech32HRP)
	}
	return cosmos.AccAddressFromUncompressedHRP(hrp, uncompressed)
}

// HRPFromNetwork returns osmo for empty/osmosis/osmo-test-5/osmosis-1 and
// platform nenv IDs (nenv_osmosis_testnet_test / nenv_osmosis_mainnet_live).
// Hub and Celestia labels are returned so callers can reject them.
// Any other label returns empty (fail-closed; no silent cosmos or osmo).
func HRPFromNetwork(network string) string {
	n := strings.ToLower(strings.TrimSpace(network))
	switch {
	case n == "" || n == "osmosis" || n == "osmo" || n == "osmo-test-5" || n == "osmosis-1" ||
		n == "nenv_osmosis_testnet_test" || n == "nenv_osmosis_mainnet_live":
		return Bech32HRP
	case n == "cosmos" || n == "cosmoshub" || n == "hub" || n == "mainnet" || n == "local-cosmoshub" || strings.HasPrefix(n, "cosmos"):
		return cosmos.Bech32HRP
	case n == "celestia" || n == "mocha" || n == "arabica" || strings.HasPrefix(n, "celestia"):
		return cosmos.Bech32HRPCelestia
	case strings.HasPrefix(n, "hrp:"):
		return strings.TrimSpace(n[len("hrp:"):])
	default:
		return ""
	}
}

// DecodeAccAddress verifies the osmo HRP.
func DecodeAccAddress(addr string) ([]byte, error) {
	return cosmos.DecodeAccAddressHRP(addr, Bech32HRP)
}
