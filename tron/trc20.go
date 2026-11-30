package tron

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// trc20TransferSelector is transfer(address,uint256) — same 4 bytes as ERC-20 / signer.
const trc20TransferSelector = "a9059cbb"

// PackTRC20TransferData ABI-encodes transfer(to, amount) for a 21-byte 0x41-prefixed
// TRON address payload (Base58-decoded). Matches signer trc20TransferCalldata.
func PackTRC20TransferData(toBase58 string, amount *big.Int) ([]byte, error) {
	toPayload, err := base58CheckDecode(toBase58)
	if err != nil {
		return nil, fmt.Errorf("tron: trc20 to: %w", err)
	}
	return packTRC20TransferCalldata(toPayload, amount)
}

// DecodeTRC20TransferData unpacks transfer(address,uint256) calldata into the
// 20-byte EVM-style address word (no 0x41 prefix) and amount.
func DecodeTRC20TransferData(data []byte) (toWord [20]byte, amount *big.Int, err error) {
	if len(data) != 4+32+32 {
		return toWord, nil, fmt.Errorf("tron: trc20 calldata length %d, want 68", len(data))
	}
	wantSel, _ := hex.DecodeString(trc20TransferSelector)
	if !bytesEqual(data[:4], wantSel) {
		return toWord, nil, fmt.Errorf("tron: trc20 selector mismatch")
	}
	word := data[4 : 4+32]
	for i := 0; i < 12; i++ {
		if word[i] != 0 {
			return toWord, nil, fmt.Errorf("tron: trc20 address word not left-padded")
		}
	}
	copy(toWord[:], word[12:])
	amount = new(big.Int).SetBytes(data[4+32:])
	if amount.Sign() <= 0 {
		return toWord, nil, fmt.Errorf("tron: trc20 amount must be positive")
	}
	return toWord, amount, nil
}

func packTRC20TransferCalldata(toPayload []byte, amount *big.Int) ([]byte, error) {
	if len(toPayload) != 21 || toPayload[0] != 0x41 {
		return nil, fmt.Errorf("tron: trc20 to address must be a 21-byte 41-prefixed payload")
	}
	if amount == nil || amount.Sign() <= 0 || amount.BitLen() > 256 {
		return nil, fmt.Errorf("tron: trc20 amount must be a positive uint256")
	}
	selector, err := hex.DecodeString(trc20TransferSelector)
	if err != nil {
		return nil, err
	}
	word := make([]byte, 32)
	copy(word[12:], toPayload[1:])
	amt := make([]byte, 32)
	amount.FillBytes(amt)
	out := make([]byte, 0, 4+32+32)
	out = append(out, selector...)
	out = append(out, word...)
	out = append(out, amt...)
	return out, nil
}

func parseDataHex(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if s == "" {
		return nil, nil
	}
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("tron: data hex odd length")
	}
	return hex.DecodeString(s)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
