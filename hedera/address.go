package hedera

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// AddressFromPubKey encodes a 32-byte Ed25519 key as a lowercase hex alias.
func AddressFromPubKey(pub []byte) (string, error) {
	return AccountAliasFromEd25519Pub(pub)
}

// AccountAliasFromEd25519Pub matches 02 hedera.AccountAliasFromEd25519Pub.
// The result is not a shard.realm.num account ID.
func AccountAliasFromEd25519Pub(pub []byte) (string, error) {
	if len(pub) != 32 {
		return "", fmt.Errorf("hedera: ed25519 pubkey len %d", len(pub))
	}
	return hex.EncodeToString(pub), nil
}

// NormalizeAlias returns lowercase 64-digit hexadecimal alias text.
func NormalizeAlias(addr string) string {
	a := strings.TrimSpace(strings.ToLower(addr))
	a = strings.TrimPrefix(a, "0x")
	if len(a) != 64 {
		return ""
	}
	for _, c := range a {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return a
}

// ValidateAlias checks a public-key alias, not a numeric account ID.
func ValidateAlias(addr string) error {
	if NormalizeAlias(addr) == "" {
		return fmt.Errorf("hedera: invalid ed25519 alias %q", addr)
	}
	return nil
}

// CanonicalAccountID checks shard.realm.num and returns the canonical text.
// Leading zeros are rejected so the protobuf account number is unambiguous.
func CanonicalAccountID(id string) (string, error) {
	if strings.TrimSpace(id) != id || id == "" {
		return "", fmt.Errorf("hedera: account id must be shard.realm.num")
	}
	parts := strings.Split(id, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("hedera: account id must be shard.realm.num")
	}
	nums := make([]int64, 3)
	for i, p := range parts {
		n, err := parseCanonicalInt(p)
		if err != nil {
			return "", fmt.Errorf("hedera: account id: %w", err)
		}
		nums[i] = n
	}
	canon := fmt.Sprintf("%d.%d.%d", nums[0], nums[1], nums[2])
	if canon != id {
		return "", fmt.Errorf("hedera: account id must be canonical shard.realm.num")
	}
	return canon, nil
}

// ValidateAccountID requires a canonical shard.realm.num account ID.
func ValidateAccountID(id string) error {
	_, err := CanonicalAccountID(id)
	return err
}

func parseAccountID(id string) (shard, realm, num int64, err error) {
	if _, err = CanonicalAccountID(id); err != nil {
		return 0, 0, 0, err
	}
	parts := strings.Split(id, ".")
	shard, _ = strconv.ParseInt(parts[0], 10, 64)
	realm, _ = strconv.ParseInt(parts[1], 10, 64)
	num, _ = strconv.ParseInt(parts[2], 10, 64)
	return shard, realm, num, nil
}

func parseCanonicalInt(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty segment")
	}
	for i, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("non-digit segment")
		}
		if i == 0 && r == '0' && len(s) > 1 {
			return 0, fmt.Errorf("leading zero")
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("out of range")
	}
	return n, nil
}
