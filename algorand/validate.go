package algorand

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// ValidatePlan checks network genesis, accounts, note and numeric bounds offline.
func ValidatePlan(plan TransferPlan) error {
	net := strings.ToLower(strings.TrimSpace(plan.Network))
	switch net {
	case NetworkTestnet, NetworkLocal:
	default:
		return fmt.Errorf("algorand: network must be %s or %s", NetworkTestnet, NetworkLocal)
	}
	if strings.TrimSpace(plan.GenesisID) != GenesisIDTestNet {
		return fmt.Errorf("algorand: genesisId not allowed for testnet/local")
	}
	if strings.TrimSpace(plan.GenesisHashB64) != GenesisHashTestNetB64 {
		return fmt.Errorf("algorand: genesisHashB64 not allowed for testnet/local")
	}
	if _, err := base64.StdEncoding.DecodeString(plan.GenesisHashB64); err != nil {
		return fmt.Errorf("algorand: genesisHashB64: %w", err)
	}
	snd := NormalizeAddress(plan.Sender)
	rcv := NormalizeAddress(plan.Receiver)
	if err := ValidateAddress(snd); err != nil {
		return fmt.Errorf("algorand: sender: %w", err)
	}
	if snd != plan.Sender {
		return fmt.Errorf("algorand: sender must be normalized")
	}
	if err := ValidateAddress(rcv); err != nil {
		return fmt.Errorf("algorand: receiver: %w", err)
	}
	if rcv != plan.Receiver {
		return fmt.Errorf("algorand: receiver must be normalized")
	}
	if snd == rcv {
		return fmt.Errorf("algorand: sender and receiver must differ")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	derived, err := AccountAddressFromEd25519Pub(pub)
	if err != nil {
		return fmt.Errorf("algorand: signingPubKeyHex: %w", err)
	}
	if derived != snd {
		return fmt.Errorf("algorand: signingPubKeyHex does not match sender")
	}
	if _, err := parsePositiveDecimal("amountMicro", plan.AmountMicro); err != nil {
		return err
	}
	if _, err := parsePositiveDecimal("feeMicro", plan.FeeMicro); err != nil {
		return err
	}
	first, err := parseNonNegDecimal("firstValid", plan.FirstValid)
	if err != nil {
		return err
	}
	last, err := parsePositiveDecimal("lastValid", plan.LastValid)
	if err != nil {
		return err
	}
	if last <= first {
		return fmt.Errorf("algorand: lastValid must be > firstValid")
	}
	if last-first > DefaultValidityWindow {
		return fmt.Errorf("algorand: validity window exceeds %d", DefaultValidityWindow)
	}
	if _, err := NormalizeNote(plan.Note); err != nil {
		return err
	}
	return nil
}

// NormalizeNote trims the note. Empty notes are allowed (withdrawal / non-SHARED_MEMO
// payments); SHARED_MEMO deposits still supply a nonempty credential note at the caller.
func NormalizeNote(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) > NoteMaxLen {
		return "", fmt.Errorf("algorand: note exceeds %d bytes", NoteMaxLen)
	}
	return s, nil
}

func noteBytes(plan TransferPlan) ([]byte, error) {
	note, err := NormalizeNote(plan.Note)
	if err != nil {
		return nil, err
	}
	if note == "" {
		return nil, nil
	}
	return []byte(note), nil
}

func parseSigningPubKey(s string) ([]byte, error) {
	if strings.TrimSpace(s) != s || len(s) != 64 || strings.ToLower(s) != s {
		return nil, fmt.Errorf("algorand: signingPubKeyHex must be 64 lower hex characters")
	}
	pub, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("algorand: signingPubKeyHex is not hex: %w", err)
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("algorand: signingPubKeyHex must be 32 bytes")
	}
	return pub, nil
}

func parsePositiveDecimal(name, s string) (uint64, error) {
	n, err := parseNonNegDecimal(name, s)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("algorand: %s must be positive", name)
	}
	return n, nil
}

func parseNonNegDecimal(name, s string) (uint64, error) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, fmt.Errorf("algorand: %s must be a non-negative integer decimal string", name)
	}
	for i, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("algorand: %s must be a non-negative integer decimal string", name)
		}
		if i == 0 && r == '0' && len(s) > 1 {
			return 0, fmt.Errorf("algorand: %s must not have leading zeros", name)
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("algorand: %s is out of range", name)
	}
	return n, nil
}