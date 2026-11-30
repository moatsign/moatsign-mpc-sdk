package cardano

import (
	"fmt"
	"math/big"
	"strings"
)

// ParseLovelaceDecimal parses a non-negative decimal lovelace string.
func ParseLovelaceDecimal(field, raw string) (*big.Int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("cardano plan: %s required", field)
	}
	if strings.HasPrefix(s, "+") || strings.HasPrefix(s, "-") || strings.ContainsAny(s, ".eExX_") {
		return nil, fmt.Errorf("cardano plan: %s must be plain decimal", field)
	}
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("cardano plan: %s invalid decimal", field)
	}
	if v.Sign() < 0 {
		return nil, fmt.Errorf("cardano plan: %s must be >= 0", field)
	}
	return v, nil
}

// ParsePositiveLovelaceDecimal parses a positive (>0) decimal lovelace string.
func ParsePositiveLovelaceDecimal(field, raw string) (*big.Int, error) {
	v, err := ParseLovelaceDecimal(field, raw)
	if err != nil {
		return nil, err
	}
	if v.Sign() <= 0 {
		return nil, fmt.Errorf("cardano plan: %s must be > 0", field)
	}
	return v, nil
}

// FeeLovelace returns minFeeA*size + minFeeB.
func FeeLovelace(minFeeA, minFeeB, sizeBytes uint64) (*big.Int, error) {
	a := new(big.Int).SetUint64(minFeeA)
	b := new(big.Int).SetUint64(minFeeB)
	sz := new(big.Int).SetUint64(sizeBytes)
	fee := new(big.Int).Mul(a, sz)
	fee.Add(fee, b)
	return fee, nil
}
