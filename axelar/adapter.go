package axelar

import (
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
)

const (
	Bech32HRP       = cosmos.Bech32HRPAxelar
	NativeDenomUAXL = "uaxl"
	DefaultChainID  = "axelar-testnet-lisbon-3"
	LiveChainID     = "axelar-dojo-1"

	SchemeSecp256k1 = cosmos.SchemeSecp256k1
	PayloadDigest   = cosmos.PayloadDigest
	NativeInputID   = cosmos.NativeInputID
)

// TransferPlan freezes an Axelar bank MsgSend (SIGN_MODE_DIRECT, memo required).
type TransferPlan = cosmos.TransferPlan

// Prepared is the Prepare result.
type Prepared = cosmos.Prepared

// Signature binds a 65-byte eth-style recoverable signature.
type Signature = cosmos.Signature

// SigningInput is re-exported for callers that inspect Prepare inputs.
type SigningInput = cosmos.SigningInput

// ValidatePlan checks axelar1 addresses, uaxl denom, and shared_memo.
func ValidatePlan(plan TransferPlan) error {
	if err := cosmos.ValidatePlanFor(plan, Bech32HRP, NativeDenomUAXL); err != nil {
		return fmt.Errorf("axelar: %w", err)
	}
	return nil
}

// Prepare validates and returns the SignDoc digest.
// It calls cosmos.PrepareFor(axelar, uaxl) and never cosmos.Prepare (uatom/cosmos).
func Prepare(plan TransferPlan) (Prepared, error) {
	prepared, err := cosmos.PrepareFor(plan, Bech32HRP, NativeDenomUAXL)
	if err != nil {
		return Prepared{}, fmt.Errorf("axelar: %w", err)
	}
	return prepared, nil
}

// Assemble attaches the signature and returns TxRaw bytes.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	raw, err := cosmos.AssembleFor(plan, Bech32HRP, NativeDenomUAXL, signatures)
	if err != nil {
		return nil, fmt.Errorf("axelar: %w", err)
	}
	return raw, nil
}

// VerifySigned checks TxRaw against the frozen plan (memo preserved).
func VerifySigned(rawTx []byte, plan TransferPlan) error {
	if err := cosmos.VerifySignedFor(rawTx, plan, Bech32HRP, NativeDenomUAXL); err != nil {
		return fmt.Errorf("axelar: %w", err)
	}
	return nil
}

// TxHash returns the Tendermint tx hash hex.
func TxHash(rawTx []byte) (string, error) {
	return cosmos.TxHash(rawTx)
}

// AccAddressFromUncompressed derives an axelar1… address.
func AccAddressFromUncompressed(uncompressed []byte) (string, error) {
	return cosmos.AccAddressFromUncompressedHRP(Bech32HRP, uncompressed)
}

// AccAddressFromCompressed derives an axelar1… address from a compressed key.
func AccAddressFromCompressed(compressed []byte) (string, error) {
	return cosmos.AccAddressFromCompressedHRP(Bech32HRP, compressed)
}

// AddressFromUncompressed maps network labels to HRP (default axelar).
// Hub, Celestia, Osmosis, Babylon and unknown labels are rejected so this profile cannot emit cosmos1.
func AddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	hrp := HRPFromNetwork(network)
	if hrp != Bech32HRP {
		return "", fmt.Errorf("axelar: network %q maps to hrp %q, want %s (refuse cosmos1/celestia1/osmo1/bbn1/unknown)", network, hrp, Bech32HRP)
	}
	return cosmos.AccAddressFromUncompressedHRP(hrp, uncompressed)
}

// HRPFromNetwork returns axelar for empty/axelar/axelar-testnet-lisbon-3/axelar-dojo-1.
// Known foreign labels are returned so callers can reject them.
// Any other label, including bbn-test-5, returns empty (fail-closed).
func HRPFromNetwork(network string) string {
	n := strings.ToLower(strings.TrimSpace(network))
	switch {
	case n == "" || n == "axelar" || n == DefaultChainID || n == LiveChainID:
		return Bech32HRP
	case n == "cosmos" || n == "cosmoshub" || n == "hub" || n == "mainnet" || n == "local-cosmoshub" || strings.HasPrefix(n, "cosmos"):
		return cosmos.Bech32HRP
	case n == "celestia" || n == "mocha" || n == "arabica" || strings.HasPrefix(n, "celestia"):
		return cosmos.Bech32HRPCelestia
	case n == "osmosis" || n == "osmo" || n == "osmo-test-5" || n == "osmosis-1":
		return cosmos.Bech32HRPOsmosis
	case n == "babylon" || n == "bbn" || n == "bbn-test-6" || n == "bbn-1":
		return cosmos.Bech32HRPBabylon
	case strings.HasPrefix(n, "hrp:"):
		return strings.TrimSpace(n[len("hrp:"):])
	default:
		return ""
	}
}

// DecodeAccAddress verifies the axelar HRP.
func DecodeAccAddress(addr string) ([]byte, error) {
	return cosmos.DecodeAccAddressHRP(addr, Bech32HRP)
}
