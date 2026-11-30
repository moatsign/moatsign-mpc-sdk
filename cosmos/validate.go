package cosmos

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// MemoTextMaxLen limits memo text in bytes.
const MemoTextMaxLen = 256

// ValidatePlan checks frozen MsgSend fields offline for Hub cosmos
// (HRP=cosmos, denom=uatom).
func ValidatePlan(plan TransferPlan) error {
	return ValidatePlanFor(plan, Bech32HRP, NativeDenomUAtom)
}

// ValidatePlanFor is HRP/denom-parameterized validation for cosmos-family
// chains (celestia uses HRP=celestia + denom=utia). Wrong HRP (e.g. cosmos1
// when wantHRP=celestia) is rejected.
func ValidatePlanFor(plan TransferPlan, wantHRP, denom string) error {
	wantHRP = strings.TrimSpace(wantHRP)
	denom = strings.TrimSpace(denom)
	if wantHRP == "" || denom == "" {
		return fmt.Errorf("cosmos: ValidatePlanFor requires hrp and denom")
	}
	if err := requireExact("chainId", plan.ChainID); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("accountNumber", plan.AccountNumber); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("sequence", plan.Sequence); err != nil {
		return err
	}
	if err := requireExact("fromAddress", plan.FromAddress); err != nil {
		return err
	}
	if err := requireExact("toAddress", plan.ToAddress); err != nil {
		return err
	}
	from := strings.TrimSpace(plan.FromAddress)
	to := strings.TrimSpace(plan.ToAddress)
	if _, err := DecodeAccAddressHRP(from, wantHRP); err != nil {
		return fmt.Errorf("cosmos: fromAddress: %w", err)
	}
	if _, err := DecodeAccAddressHRP(to, wantHRP); err != nil {
		return fmt.Errorf("cosmos: toAddress: %w", err)
	}
	if from != plan.FromAddress || to != plan.ToAddress {
		return fmt.Errorf("cosmos: addresses must be trimmed exact form")
	}
	if from == to {
		return fmt.Errorf("cosmos: fromAddress and toAddress must differ")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	derived, err := AccAddressFromCompressedHRP(wantHRP, pub)
	if err != nil {
		return fmt.Errorf("cosmos: signingPubKeyHex: %w", err)
	}
	if derived != from {
		return fmt.Errorf("cosmos: signingPubKeyHex does not match fromAddress")
	}
	if strings.TrimSpace(plan.Denom) != denom {
		return fmt.Errorf("cosmos: denom %q want %s", plan.Denom, denom)
	}
	if plan.FeeDenom != plan.Denom {
		return fmt.Errorf("cosmos: feeDenom must match denom")
	}
	if _, err := parsePositiveDecimal("amount", plan.Amount); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("feeAmount", plan.FeeAmount); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("gasLimit", plan.GasLimit); err != nil {
		return err
	}
	if plan.TimeoutHeight != "" {
		if _, err := parseNonNegDecimal("timeoutHeight", plan.TimeoutHeight); err != nil {
			return err
		}
	}
	// Shared_memo MPC template (P1-A / §9.1): memo is mandatory for Hub shared
	// deposit identification. Empty / whitespace-only → Prepare rejects.
	if strings.TrimSpace(plan.Memo) == "" {
		return fmt.Errorf("cosmos: memo required (shared_memo)")
	}
	if strings.TrimSpace(plan.Memo) != plan.Memo {
		return fmt.Errorf("cosmos: memo must not have leading/trailing space")
	}
	if err := validateMemoText(plan.Memo); err != nil {
		return fmt.Errorf("cosmos: memo: %w", err)
	}
	return nil
}

func validateMemoText(s string) error {
	if len(s) > MemoTextMaxLen {
		return fmt.Errorf("memo exceeds %d bytes", MemoTextMaxLen)
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		switch r {
		case '.', '_', '-', ':', '/':
			continue
		default:
			return fmt.Errorf("memo has disallowed character")
		}
	}
	return nil
}

func parseSigningPubKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) != 66 {
		return nil, fmt.Errorf("cosmos: signingPubKeyHex must be 66 hex characters")
	}
	pub, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("cosmos: signingPubKeyHex is not hex: %w", err)
	}
	if pub[0] != 0x02 && pub[0] != 0x03 {
		return nil, fmt.Errorf("cosmos: signingPubKeyHex must be compressed secp256k1")
	}
	return pub, nil
}

func parsePositiveDecimal(name, s string) (uint64, error) {
	n, err := parseNonNegDecimal(name, s)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("cosmos: %s must be positive", name)
	}
	return n, nil
}

func parseNonNegDecimal(name, s string) (uint64, error) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, fmt.Errorf("cosmos: %s must be a non-negative integer decimal string", name)
	}
	for i, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("cosmos: %s must be a non-negative integer decimal string", name)
		}
		if i == 0 && r == '0' && len(s) > 1 {
			return 0, fmt.Errorf("cosmos: %s must not have leading zeros", name)
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("cosmos: %s is out of range", name)
	}
	return n, nil
}

func requireExact(name, value string) error {
	if strings.TrimSpace(value) != value || value == "" {
		return fmt.Errorf("cosmos: %s must be a non-empty exact string", name)
	}
	return nil
}
