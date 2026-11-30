package celestia

import (
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
)

const (
	Bech32HRP       = cosmos.Bech32HRPCelestia
	NativeDenomUTIA = "utia"
	DefaultChainID  = "mocha-4"

	SchemeSecp256k1 = cosmos.SchemeSecp256k1
	PayloadDigest   = cosmos.PayloadDigest
	NativeInputID   = cosmos.NativeInputID
)

// TransferPlan freezes a Celestia bank MsgSend (SIGN_MODE_DIRECT, memo required).
type TransferPlan = cosmos.TransferPlan

// Prepared is the Prepare result.
type Prepared = cosmos.Prepared

// Signature binds a 65-byte eth-style recoverable signature.
type Signature = cosmos.Signature

// SigningInput is re-exported for callers that inspect Prepare inputs.
type SigningInput = cosmos.SigningInput

// ValidatePlan checks celestia1 addresses, utia denom, and shared_memo.
func ValidatePlan(plan TransferPlan) error {
	if err := cosmos.ValidatePlanFor(plan, Bech32HRP, NativeDenomUTIA); err != nil {
		return fmt.Errorf("celestia: %w", err)
	}
	return nil
}

// Prepare validates and returns the SignDoc digest.
func Prepare(plan TransferPlan) (Prepared, error) {
	prepared, err := cosmos.PrepareFor(plan, Bech32HRP, NativeDenomUTIA)
	if err != nil {
		return Prepared{}, fmt.Errorf("celestia: %w", err)
	}
	return prepared, nil
}

// Assemble attaches the signature and returns TxRaw bytes.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	raw, err := cosmos.AssembleFor(plan, Bech32HRP, NativeDenomUTIA, signatures)
	if err != nil {
		return nil, fmt.Errorf("celestia: %w", err)
	}
	return raw, nil
}

// VerifySigned checks TxRaw against the frozen plan (memo preserved).
func VerifySigned(rawTx []byte, plan TransferPlan) error {
	if err := cosmos.VerifySignedFor(rawTx, plan, Bech32HRP, NativeDenomUTIA); err != nil {
		return fmt.Errorf("celestia: %w", err)
	}
	return nil
}

// TxHash returns the Tendermint tx hash hex.
func TxHash(rawTx []byte) (string, error) {
	return cosmos.TxHash(rawTx)
}

// AccAddressFromUncompressed derives a celestia1… address.
func AccAddressFromUncompressed(uncompressed []byte) (string, error) {
	return cosmos.AccAddressFromUncompressedHRP(Bech32HRP, uncompressed)
}

// AccAddressFromCompressed derives a celestia1… address from a compressed key.
func AccAddressFromCompressed(compressed []byte) (string, error) {
	return cosmos.AccAddressFromCompressedHRP(Bech32HRP, compressed)
}

// AddressFromUncompressed maps network labels to HRP (default celestia).
// Explicit "cosmos" / wrong HRP labels that would emit cosmos1 are rejected
// for the celestia profile — callers must use profile=cosmos for Hub cosmos.
func AddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	hrp := HRPFromNetwork(network)
	if hrp != Bech32HRP {
		return "", fmt.Errorf("celestia: network %q maps to hrp %q, want %s (refuse cosmos1)", network, hrp, Bech32HRP)
	}
	return cosmos.AccAddressFromUncompressedHRP(hrp, uncompressed)
}

// HRPFromNetwork returns celestia for empty/celestia/mocha/arabica; rejects cosmos.
func HRPFromNetwork(network string) string {
	n := strings.ToLower(strings.TrimSpace(network))
	switch {
	case n == "" || n == "celestia" || n == "mocha" || n == "arabica" || n == "mocha-4" || n == "celestia-mocha":
		return Bech32HRP
	case n == "cosmos" || n == "cosmoshub" || n == "hub" || strings.HasPrefix(n, "cosmos"):
		return cosmos.Bech32HRP // caller must reject
	case strings.HasPrefix(n, "hrp:"):
		return strings.TrimSpace(n[len("hrp:"):])
	default:
		return Bech32HRP
	}
}

// DecodeAccAddress verifies celestia HRP.
func DecodeAccAddress(addr string) ([]byte, error) {
	return cosmos.DecodeAccAddressHRP(addr, Bech32HRP)
}
