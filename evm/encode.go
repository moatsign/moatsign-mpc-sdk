package evm

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

// CheckLowS rejects an S value above the secp256k1 half-order.
func CheckLowS(s []byte) error {
	n := crypto.S256().Params().N
	half := new(big.Int).Rsh(n, 1)
	sv := new(big.Int).SetBytes(s)
	if sv.Sign() <= 0 || sv.Cmp(n) >= 0 || sv.Cmp(half) > 0 {
		return errors.New("S is not low")
	}
	return nil
}

func parseBig(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("missing integer")
	}
	n := new(big.Int)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if _, ok := n.SetString(s[2:], 16); !ok {
			return nil, fmt.Errorf("bad hex integer %q", s)
		}
		return n, nil
	}
	if _, ok := n.SetString(s, 10); !ok {
		return nil, fmt.Errorf("bad integer %q", s)
	}
	return n, nil
}

func parseHex(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return nil, nil
	}
	if len(s)%2 == 1 {
		s = "0" + s
	}
	return hex.DecodeString(s)
}
