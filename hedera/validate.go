package hedera

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

type frozenPlan struct {
	payerPub                []byte
	toAlias                 []byte
	toShard, toRealm, toNum int64
	toIsAlias               bool
	amount                  int64
	maxFee                  uint64
	nodeShard, nodeRealm    int64
	nodeNum                 int64
	startSec, startNanos    int64
	duration                int64
	memo                    string
	payer                   string
	payerShard, payerRealm  int64
	payerNum                int64
	payerHasNum             bool
}

// ValidatePlan checks testnet-only HBAR transfer fields offline.
func ValidatePlan(plan TransferPlan) error {
	_, err := freezePlan(plan)
	return err
}

// NormalizeMemoText trims and validates a nonempty memo.
// Character class and byte cap match 02 hedera.NormalizeMemoText.
func NormalizeMemoText(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("hedera: memo_text required")
	}
	if len(s) > MemoTextMaxLen {
		return "", fmt.Errorf("hedera: memo_text exceeds %d bytes", MemoTextMaxLen)
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		switch r {
		case '.', '_', '-', ':', '/':
			continue
		default:
			return "", fmt.Errorf("hedera: memo_text has disallowed character")
		}
	}
	return s, nil
}

func freezePlan(plan TransferPlan) (frozenPlan, error) {
	var out frozenPlan
	net := strings.TrimSpace(plan.Network)
	low := strings.ToLower(net)
	if strings.Contains(low, "mainnet") {
		return out, fmt.Errorf("hedera: mainnet is not enabled")
	}
	if net != NetworkTestnet {
		return out, fmt.Errorf("hedera: network must be %s", NetworkTestnet)
	}
	payer, err := requireNormalizedAlias("payer", plan.Payer)
	if err != nil {
		return out, err
	}
	from, err := requireNormalizedAlias("from", plan.From)
	if err != nil {
		return out, err
	}
	if payer != from {
		return out, fmt.Errorf("hedera: from must equal payer")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return out, err
	}
	if hex.EncodeToString(pub) != payer {
		return out, fmt.Errorf("hedera: signingPubKeyHex does not match payer")
	}
	var payerShard, payerRealm, payerNum int64
	payerHasNum := false
	if id := strings.TrimSpace(plan.PayerAccountID); id != "" {
		if _, err := CanonicalAccountID(id); err != nil {
			return out, fmt.Errorf("hedera: payerAccountId: %w", err)
		}
		payerShard, payerRealm, payerNum, err = parseAccountID(id)
		if err != nil {
			return out, fmt.Errorf("hedera: payerAccountId: %w", err)
		}
		payerHasNum = true
	}
	toIsAlias := false
	var toAlias []byte
	var toShard, toRealm, toNum int64
	if NormalizeAlias(plan.To) != "" {
		to, err := requireNormalizedAlias("to", plan.To)
		if err != nil {
			return out, err
		}
		if to == payer {
			return out, fmt.Errorf("hedera: to must differ from payer")
		}
		raw, err := hex.DecodeString(to)
		if err != nil {
			return out, err
		}
		toAlias = raw
		toIsAlias = true
	} else {
		if _, err := CanonicalAccountID(plan.To); err != nil {
			return out, fmt.Errorf("hedera: to: %w", err)
		}
		toShard, toRealm, toNum, err = parseAccountID(plan.To)
		if err != nil {
			return out, fmt.Errorf("hedera: to: %w", err)
		}
	}
	amount, err := parsePositiveInt("amountTinybars", plan.AmountTinybars)
	if err != nil {
		return out, err
	}
	fee, err := parsePositiveUint("maxFeeTinybars", plan.MaxFeeTinybars)
	if err != nil {
		return out, err
	}
	if _, err := CanonicalAccountID(plan.NodeAccountID); err != nil {
		return out, fmt.Errorf("hedera: nodeAccountId: %w", err)
	}
	nodeShard, nodeRealm, nodeNum, err := parseAccountID(plan.NodeAccountID)
	if err != nil {
		return out, fmt.Errorf("hedera: nodeAccountId: %w", err)
	}
	startSec, err := parsePositiveInt("validStartSeconds", plan.ValidStartSeconds)
	if err != nil {
		return out, err
	}
	startNanos, err := parseNonNegInt("validStartNanos", plan.ValidStartNanos)
	if err != nil {
		return out, err
	}
	if startNanos > 999999999 {
		return out, fmt.Errorf("hedera: validStartNanos out of range")
	}
	duration, err := parsePositiveInt("validDurationSeconds", plan.ValidDurationSeconds)
	if err != nil {
		return out, err
	}
	if duration > MaxValidDurationSeconds {
		return out, fmt.Errorf("hedera: validDurationSeconds exceeds %d", MaxValidDurationSeconds)
	}
	memo, err := NormalizeMemoText(plan.Memo)
	if err != nil {
		return out, err
	}
	if memo != plan.Memo {
		return out, fmt.Errorf("hedera: memo must be normalized")
	}
	out = frozenPlan{
		payerPub: pub, toAlias: toAlias, toIsAlias: toIsAlias,
		toShard: toShard, toRealm: toRealm, toNum: toNum,
		amount: amount, maxFee: fee,
		nodeShard: nodeShard, nodeRealm: nodeRealm, nodeNum: nodeNum,
		startSec: startSec, startNanos: startNanos, duration: duration,
		memo: memo, payer: payer,
		payerShard: payerShard, payerRealm: payerRealm, payerNum: payerNum,
		payerHasNum: payerHasNum,
	}
	return out, nil
}

func requireNormalizedAlias(name, addr string) (string, error) {
	if err := ValidateAlias(addr); err != nil {
		return "", fmt.Errorf("hedera: %s: %w", name, err)
	}
	norm := NormalizeAlias(addr)
	if norm != addr {
		return "", fmt.Errorf("hedera: %s must be normalized", name)
	}
	return norm, nil
}

func parseSigningPubKey(s string) ([]byte, error) {
	if strings.TrimSpace(s) != s || len(s) != 64 || strings.ToLower(s) != s {
		return nil, fmt.Errorf("hedera: signingPubKeyHex must be 64 lower hex characters")
	}
	pub, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("hedera: signingPubKeyHex is not hex: %w", err)
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("hedera: signingPubKeyHex must be 32 bytes")
	}
	return pub, nil
}

func parsePositiveInt(name, s string) (int64, error) {
	n, err := parseNonNegInt(name, s)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("hedera: %s must be positive", name)
	}
	return n, nil
}

func parseNonNegInt(name, s string) (int64, error) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, fmt.Errorf("hedera: %s must be a non-negative integer decimal string", name)
	}
	for i, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("hedera: %s must be a non-negative integer decimal string", name)
		}
		if i == 0 && r == '0' && len(s) > 1 {
			return 0, fmt.Errorf("hedera: %s must not have leading zeros", name)
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("hedera: %s is out of range", name)
	}
	return n, nil
}

func parsePositiveUint(name, s string) (uint64, error) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, fmt.Errorf("hedera: %s must be a positive integer decimal string", name)
	}
	for i, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("hedera: %s must be a positive integer decimal string", name)
		}
		if i == 0 && r == '0' && len(s) > 1 {
			return 0, fmt.Errorf("hedera: %s must not have leading zeros", name)
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("hedera: %s is out of range", name)
	}
	if n == 0 {
		return 0, fmt.Errorf("hedera: %s must be positive", name)
	}
	return n, nil
}
