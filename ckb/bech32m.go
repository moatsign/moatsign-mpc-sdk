package ckb

import (
	"fmt"
	"strings"
)

// CKB full addresses can exceed the BIP-173 length limit. This codec uses
// BIP-350 checksums without imposing the 90-character limit.

const bechCharset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bechGen = []int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

const bech32mConst = 0x2bc830a3

func bechPolymod(values []int) int {
	chk := 1
	for _, v := range values {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ v
		for i := 0; i < 5; i++ {
			if (b>>uint(i))&1 == 1 {
				chk ^= bechGen[i]
			}
		}
	}
	return chk
}

func bechHRPExpand(hrp string) []int {
	ret := make([]int, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		ret = append(ret, int(hrp[i]>>5))
	}
	ret = append(ret, 0)
	for i := 0; i < len(hrp); i++ {
		ret = append(ret, int(hrp[i]&31))
	}
	return ret
}

func bechCreateChecksum(hrp string, data []int) []int {
	values := append(bechHRPExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bechPolymod(values) ^ bech32mConst
	ret := make([]int, 6)
	for i := 0; i < 6; i++ {
		ret[i] = (polymod >> uint(5*(5-i))) & 31
	}
	return ret
}

func bechVerifyChecksum(hrp string, data []int) bool {
	return bechPolymod(append(bechHRPExpand(hrp), data...)) == bech32mConst
}

func bechEncodeM(hrp string, data []byte) (string, error) {
	if err := bechCheckHRP(hrp); err != nil {
		return "", err
	}
	values := make([]int, len(data))
	for i, v := range data {
		if v > 31 {
			return "", fmt.Errorf("ckb: bech32 data value out of range")
		}
		values[i] = int(v)
	}
	checksum := bechCreateChecksum(hrp, values)
	combined := append(values, checksum...)
	var b strings.Builder
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, v := range combined {
		b.WriteByte(bechCharset[v])
	}
	return b.String(), nil
}

func bechDecodeM(addr string) (hrp string, data []byte, err error) {
	if strings.ToLower(addr) != addr && strings.ToUpper(addr) != addr {
		return "", nil, fmt.Errorf("ckb: mixed case bech32")
	}
	addr = strings.ToLower(addr)
	pos := strings.LastIndexByte(addr, '1')
	if pos < 1 || pos+7 > len(addr) {
		return "", nil, fmt.Errorf("ckb: invalid bech32 separator")
	}
	hrp = addr[:pos]
	if err := bechCheckHRP(hrp); err != nil {
		return "", nil, err
	}
	dataPart := addr[pos+1:]
	values := make([]int, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		idx := strings.IndexByte(bechCharset, dataPart[i])
		if idx < 0 {
			return "", nil, fmt.Errorf("ckb: invalid bech32 character")
		}
		values[i] = idx
	}
	if !bechVerifyChecksum(hrp, values) {
		return "", nil, fmt.Errorf("ckb: bech32m checksum mismatch")
	}
	payload := values[:len(values)-6]
	out := make([]byte, len(payload))
	for i, v := range payload {
		out[i] = byte(v)
	}
	return hrp, out, nil
}

func bechCheckHRP(hrp string) error {
	if len(hrp) < 1 || len(hrp) > 83 {
		return fmt.Errorf("ckb: invalid bech32 hrp length")
	}
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 33 || hrp[i] > 126 {
			return fmt.Errorf("ckb: invalid bech32 hrp character")
		}
	}
	return nil
}

func convertBits(data []byte, fromBits, toBits uint8, pad bool) ([]byte, error) {
	acc := 0
	bits := uint8(0)
	maxv := (1 << toBits) - 1
	ret := make([]byte, 0, len(data)*int(fromBits)/int(toBits)+1)
	for _, value := range data {
		if value>>fromBits != 0 {
			return nil, fmt.Errorf("ckb: convertBits invalid value")
		}
		acc = (acc << fromBits) | int(value)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, fmt.Errorf("ckb: convertBits invalid padding")
	}
	return ret, nil
}
