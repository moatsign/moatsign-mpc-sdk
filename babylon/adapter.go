package babylon

import (
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
)

const (
	Bech32HRP       = cosmos.Bech32HRPBabylon
	NativeDenomUBBN = "ubbn"
	// DefaultChainID is the probed test network. bbn-test-5 is a node moniker, not this key.
	DefaultChainID = "bbn-test-6"
	LiveChainID    = "bbn-1"

	SchemeSecp256k1 = cosmos.SchemeSecp256k1
	PayloadDigest   = cosmos.PayloadDigest
	NativeInputID   = cosmos.NativeInputID
)

// TransferPlan freezes a Babylon bank MsgSend (SIGN_MODE_DIRECT, memo required).
type TransferPlan = cosmos.TransferPlan

// Prepared is the Prepare result.
type Prepared = cosmos.Prepared

// Signature binds a 65-byte eth-style recoverable signature.
type Signature = cosmos.Signature

// SigningInput is re-exported for callers that inspect Prepare inputs.
type SigningInput = cosmos.SigningInput

// ValidatePlan checks bbn1 addresses, ubbn denom, and shared_memo.
func ValidatePlan(plan TransferPlan) error {
	if err := cosmos.ValidatePlanFor(plan, Bech32HRP, NativeDenomUBBN); err != nil {
		return fmt.Errorf("babylon: %w", err)
	}
	return nil
}

// Prepare validates and returns the SignDoc digest.
// It calls cosmos.PrepareFor(bbn, ubbn) and never cosmos.Prepare (uatom/cosmos).
func Prepare(plan TransferPlan) (Prepared, error) {
	prepared, err := cosmos.PrepareFor(plan, Bech32HRP, NativeDenomUBBN)
	if err != nil {
		return Prepared{}, fmt.Errorf("babylon: %w", err)
	}
	return prepared, nil
}

// Assemble attaches the signature and returns TxRaw bytes.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	raw, err := cosmos.AssembleFor(plan, Bech32HRP, NativeDenomUBBN, signatures)
	if err != nil {
		return nil, fmt.Errorf("babylon: %w", err)
	}
	return raw, nil
}

// VerifySigned checks TxRaw against the frozen plan (memo preserved).
func VerifySigned(rawTx []byte, plan TransferPlan) error {
	if err := cosmos.VerifySignedFor(rawTx, plan, Bech32HRP, NativeDenomUBBN); err != nil {
		return fmt.Errorf("babylon: %w", err)
	}
	return nil
}

// TxHash returns the Tendermint tx hash hex.
func TxHash(rawTx []byte) (string, error) {
	return cosmos.TxHash(rawTx)
}

// AccAddressFromUncompressed derives a bbn1… address.
func AccAddressFromUncompressed(uncompressed []byte) (string, error) {
	return cosmos.AccAddressFromUncompressedHRP(Bech32HRP, uncompressed)
}

// AccAddressFromCompressed derives a bbn1… address from a compressed key.
func AccAddressFromCompressed(compressed []byte) (string, error) {
	return cosmos.AccAddressFromCompressedHRP(Bech32HRP, compressed)
}

// AddressFromUncompressed maps network labels to HRP (default bbn).
// Hub, Celestia, Osmosis, Axelar and unknown labels are rejected so this profile cannot emit cosmos1.
func AddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	hrp := HRPFromNetwork(network)
	if hrp != Bech32HRP {
		return "", fmt.Errorf("babylon: network %q maps to hrp %q, want %s (refuse cosmos1/celestia1/osmo1/axelar1/unknown)", network, hrp, Bech32HRP)
	}
	return cosmos.AccAddressFromUncompressedHRP(hrp, uncompressed)
}

// HRPFromNetwork returns bbn for empty/babylon/bbn/bbn-test-6/bbn-1 and
// platform nenv IDs (nenv_babylon_testnet_test / nenv_babylon_mainnet_live).
// bbn-test-5 is not registered and returns empty.
// Known foreign labels are returned so callers can reject them.
func HRPFromNetwork(network string) string {
	n := strings.ToLower(strings.TrimSpace(network))
	switch {
	case n == "" || n == "babylon" || n == "bbn" || n == DefaultChainID || n == LiveChainID ||
		n == "nenv_babylon_testnet_test" || n == "nenv_babylon_mainnet_live":
		return Bech32HRP
	case n == "cosmos" || n == "cosmoshub" || n == "hub" || n == "mainnet" || n == "local-cosmoshub" || strings.HasPrefix(n, "cosmos"):
		return cosmos.Bech32HRP
	case n == "celestia" || n == "mocha" || n == "arabica" || strings.HasPrefix(n, "celestia"):
		return cosmos.Bech32HRPCelestia
	case n == "osmosis" || n == "osmo" || n == "osmo-test-5" || n == "osmosis-1":
		return cosmos.Bech32HRPOsmosis
	case n == "axelar" || n == "axelar-testnet-lisbon-3" || n == "axelar-dojo-1":
		return cosmos.Bech32HRPAxelar
	case strings.HasPrefix(n, "hrp:"):
		return strings.TrimSpace(n[len("hrp:"):])
	default:
		return ""
	}
}

// DecodeAccAddress verifies the bbn HRP.
func DecodeAccAddress(addr string) ([]byte, error) {
	return cosmos.DecodeAccAddressHRP(addr, Bech32HRP)
}
