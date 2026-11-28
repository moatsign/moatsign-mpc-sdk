package protocol

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const maxIndex = 2147483647

// ParseEVMDepositPath accepts only the EVM deposit suffix 0/<index>
// matching the PoC path rules (no hardened segments, no leading zeros,
// no absolute m/ paths).
func ParseEVMDepositPath(path string) (change, index uint32, err error) {
	if path == "" {
		return 0, 0, errors.New("empty path")
	}
	if strings.Contains(path, " ") || strings.HasPrefix(path, "m") || strings.HasPrefix(path, "/") {
		return 0, 0, fmt.Errorf("reject path %q", path)
	}
	parts := strings.Split(path, "/")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("reject path %q", path)
	}
	if parts[0] != "0" {
		return 0, 0, fmt.Errorf("reject path %q", path)
	}
	idx, err := parseIndex(parts[1])
	if err != nil {
		return 0, 0, fmt.Errorf("reject path %q: %w", path, err)
	}
	return 0, idx, nil
}

// NormalizeEVMDepositPath validates and returns the canonical 0/<index> form.
func NormalizeEVMDepositPath(path string) (string, error) {
	_, index, err := ParseEVMDepositPath(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("0/%d", index), nil
}

func parseIndex(seg string) (uint32, error) {
	if seg == "" || strings.ContainsAny(seg, "'hH") {
		return 0, errors.New("hardened or empty segment")
	}
	if len(seg) > 1 && seg[0] == '0' {
		return 0, errors.New("non-canonical index")
	}
	n, err := strconv.ParseUint(seg, 10, 32)
	if err != nil || n > maxIndex {
		return 0, errors.New("index out of range")
	}
	return uint32(n), nil
}
