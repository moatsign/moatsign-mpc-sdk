package stellar

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// Network passphrases domain-separate transaction hashes.
const (
	NetworkPassphraseTestnet = "Test SDF Network ; September 2015"
	NetworkPassphrasePublic  = "Public Global Stellar Network ; September 2015"
)

const (
	MemoTypeID = "id"
	MemoIDMin  = uint64(1)
	MemoIDMax  = uint64(9223372036854775807)
)

// NetworkPassphrase maps a plan network label to the signing hash domain.
func NetworkPassphrase(network string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case NetworkTestnet:
		return NetworkPassphraseTestnet, nil
	case NetworkMainnet:
		return NetworkPassphrasePublic, nil
	default:
		return "", fmt.Errorf("stellar: unsupported network %q", network)
	}
}

// ValidatePlan checks the frozen Payment, network, signer key and memo id offline.
func ValidatePlan(plan TransferPlan) error {
	if _, err := NetworkPassphrase(plan.Network); err != nil {
		return err
	}
	src := NormalizeAddress(plan.SourceAccount)
	dst := NormalizeAddress(plan.Destination)
	if err := ValidateAddress(src); err != nil {
		return fmt.Errorf("stellar: sourceAccount: %w", err)
	}
	if src != plan.SourceAccount {
		return fmt.Errorf("stellar: sourceAccount must be normalized StrKey")
	}
	if err := ValidateAddress(dst); err != nil {
		return fmt.Errorf("stellar: destination: %w", err)
	}
	if dst != plan.Destination {
		return fmt.Errorf("stellar: destination must be normalized StrKey")
	}
	if src == dst {
		return fmt.Errorf("stellar: source and destination must differ")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	derived, err := AccountAddressFromEd25519Pub(pub)
	if err != nil {
		return fmt.Errorf("stellar: signingPubKeyHex: %w", err)
	}
	if derived != src {
		return fmt.Errorf("stellar: signingPubKeyHex does not match sourceAccount")
	}
	if _, err := parsePositiveDecimal("amountStroops", plan.AmountStroops); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("feeStroops", plan.FeeStroops); err != nil {
		return err
	}
	if _, err := parseNonNegDecimal("sequence", plan.Sequence); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("maxTime", plan.MaxTime); err != nil {
		return err
	}
	memoType := strings.TrimSpace(plan.MemoType)
	if memoType != MemoTypeID {
		return fmt.Errorf("stellar: memoType must be %q (shared_memo)", MemoTypeID)
	}
	if _, err := NormalizeMemoID(plan.MemoID); err != nil {
		return fmt.Errorf("stellar: memoId: %w", err)
	}
	return nil
}

// NormalizeMemoID trims and returns bounded canonical decimal text.
func NormalizeMemoID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("stellar: memoId required")
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return "", fmt.Errorf("stellar: memoId not uint64")
	}
	if v < MemoIDMin || v > MemoIDMax {
		return "", fmt.Errorf("stellar: memoId out of range")
	}
	return strconv.FormatUint(v, 10), nil
}

func parseSigningPubKey(s string) ([]byte, error) {
	if strings.TrimSpace(s) != s || len(s) != 64 || strings.ToLower(s) != s {
		return nil, fmt.Errorf("stellar: signingPubKeyHex must be 64 lower hex characters")
	}
	pub, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("stellar: signingPubKeyHex is not hex: %w", err)
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("stellar: signingPubKeyHex must be 32 bytes")
	}
	return pub, nil
}

func parsePositiveDecimal(name, s string) (uint64, error) {
	n, err := parseNonNegDecimal(name, s)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("stellar: %s must be positive", name)
	}
	return n, nil
}

func parseNonNegDecimal(name, s string) (uint64, error) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, fmt.Errorf("stellar: %s must be a non-negative integer decimal string", name)
	}
	for i, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("stellar: %s must be a non-negative integer decimal string", name)
		}
		if i == 0 && r == '0' && len(s) > 1 {
			return 0, fmt.Errorf("stellar: %s must not have leading zeros", name)
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("stellar: %s is out of range", name)
	}
	return n, nil
}