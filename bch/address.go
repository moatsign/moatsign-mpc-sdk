package bch

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"golang.org/x/crypto/ripemd160"
)

const (
	// PrefixMainnet and PrefixTestnet identify the supported CashAddr networks.
	PrefixMainnet = "bitcoincash"
	// PrefixTestnet is the testnet CashAddr prefix.
	PrefixTestnet = "bchtest"
	// PrefixRegtest is Bitcoin Cash Node regtest CashAddr (distinct from bchtest).
	PrefixRegtest = "bchreg"

	// VersionP2PKH20 selects a 20-byte P2PKH CashAddr payload.
	VersionP2PKH20 byte = 0

	cashAddrCharset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
)

// P2PKHAddressFromCompressedPubkey encodes a compressed key as CashAddr P2PKH.
// The network flag selects bchtest or bitcoincash (not regtest).
func P2PKHAddressFromCompressedPubkey(compressed []byte, testnet bool) (string, error) {
	if testnet {
		return P2PKHAddressForNetwork(compressed, NetworkTestnet)
	}
	return P2PKHAddressForNetwork(compressed, NetworkMainnet)
}

// P2PKHAddressForNetwork encodes with bitcoincash / bchtest / bchreg prefix.
func P2PKHAddressForNetwork(compressed []byte, network string) (string, error) {
	if len(compressed) != 33 {
		return "", fmt.Errorf("bch: compressed pubkey len %d", len(compressed))
	}
	program, err := hash160(compressed)
	if err != nil {
		return "", err
	}
	prefix, err := prefixForNetwork(network)
	if err != nil {
		return "", err
	}
	return EncodeCashAddr(prefix, append([]byte{VersionP2PKH20}, program...))
}

func prefixForNetwork(network string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case NetworkMainnet, "bitcoincash", "bch", "bch_mainnet", "bitcoincash_mainnet":
		return PrefixMainnet, nil
	case NetworkTestnet, "bch_testnet", "bitcoincash_testnet":
		return PrefixTestnet, nil
	case NetworkRegtest, "bch_regtest", "bitcoincash_regtest":
		return PrefixRegtest, nil
	default:
		return "", fmt.Errorf("bch: unsupported network %q", network)
	}
}

// ValidateAddress accepts prefixed mainnet/testnet CashAddr P2PKH only.
// Legacy Base58, Bech32, prefix-free payloads and other address types are rejected.
func ValidateAddress(addr string) error {
	a := strings.TrimSpace(addr)
	if a == "" {
		return fmt.Errorf("bch: empty address")
	}
	lower := strings.ToLower(a)
	if !strings.Contains(lower, ":") {
		return fmt.Errorf("bch: cashaddr prefix required")
	}
	if strings.HasPrefix(lower, "bc1") || strings.HasPrefix(lower, "tb1") ||
		strings.HasPrefix(lower, "ltc1") || strings.HasPrefix(lower, "tltc1") {
		return fmt.Errorf("bch: bech32 is not accepted")
	}
	prefix, payload, err := DecodeCashAddr(a)
	if err != nil {
		return err
	}
	switch prefix {
	case PrefixMainnet, PrefixTestnet, PrefixRegtest:
	default:
		return fmt.Errorf("bch: unsupported prefix %q", prefix)
	}
	if len(payload) != 21 {
		return fmt.Errorf("bch: unexpected payload length %d", len(payload))
	}
	if payload[0] != VersionP2PKH20 {
		return fmt.Errorf("bch: only p2pkh cashaddr is accepted")
	}
	return nil
}

// NormalizeAddress returns validated lowercase prefix:payload CashAddr text.
func NormalizeAddress(addr string) (string, error) {
	if err := ValidateAddress(addr); err != nil {
		return "", err
	}
	prefix, payload, err := DecodeCashAddr(addr)
	if err != nil {
		return "", err
	}
	return EncodeCashAddr(prefix, payload)
}

// EncodeCashAddr applies CashAddr encoding with a polymod terminal value of one.
func EncodeCashAddr(prefix string, payload []byte) (string, error) {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if prefix == "" || len(payload) == 0 {
		return "", fmt.Errorf("bch: empty cashaddr input")
	}
	data, err := convertBits(payload, 8, 5, true)
	if err != nil {
		return "", err
	}
	values := append(prefixExpand(prefix), data...)
	values = append(values, make([]byte, 8)...)
	mod := cashAddrPolymod(values) ^ 1
	checksum := make([]byte, 8)
	for i := 0; i < 8; i++ {
		checksum[i] = byte((mod >> uint(5*(7-i))) & 31)
	}
	combined := append(data, checksum...)
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteByte(':')
	for _, v := range combined {
		if int(v) >= len(cashAddrCharset) {
			return "", fmt.Errorf("bch: invalid cashaddr value")
		}
		b.WriteByte(cashAddrCharset[v])
	}
	return b.String(), nil
}

// DecodeCashAddr verifies the checksum and returns a lowercase prefix and eight-bit payload.
func DecodeCashAddr(addr string) (prefix string, payload []byte, err error) {
	a := strings.ToLower(strings.TrimSpace(addr))
	i := strings.LastIndexByte(a, ':')
	if i <= 0 || i == len(a)-1 {
		return "", nil, fmt.Errorf("bch: invalid cashaddr form")
	}
	prefix = a[:i]
	body := a[i+1:]
	data := make([]byte, len(body))
	for j := 0; j < len(body); j++ {
		idx := strings.IndexByte(cashAddrCharset, body[j])
		if idx < 0 {
			return "", nil, fmt.Errorf("bch: invalid cashaddr character")
		}
		data[j] = byte(idx)
	}
	if len(data) < 8 {
		return "", nil, fmt.Errorf("bch: cashaddr too short")
	}
	if cashAddrPolymod(append(prefixExpand(prefix), data...)) != 1 {
		return "", nil, fmt.Errorf("bch: cashaddr checksum mismatch")
	}
	payload, err = convertBits(data[:len(data)-8], 5, 8, false)
	if err != nil {
		return "", nil, err
	}
	return prefix, payload, nil
}

func hash160(b []byte) ([]byte, error) {
	sha := sha256.Sum256(b)
	r := ripemd160.New()
	if _, err := r.Write(sha[:]); err != nil {
		return nil, err
	}
	return r.Sum(nil), nil
}

func prefixExpand(prefix string) []byte {
	out := make([]byte, 0, len(prefix)+1)
	for i := 0; i < len(prefix); i++ {
		out = append(out, prefix[i]&31)
	}
	out = append(out, 0)
	return out
}

func cashAddrPolymod(values []byte) uint64 {
	generators := [5]uint64{0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470}
	c := uint64(1)
	for _, v := range values {
		c0 := c >> 35
		c = ((c & 0x07ffffffff) << 5) ^ uint64(v)
		for i := 0; i < 5; i++ {
			if (c0>>uint(i))&1 == 1 {
				c ^= generators[i]
			}
		}
	}
	return c
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	var ret []byte
	maxv := byte((1 << toBits) - 1)
	for _, value := range data {
		if value>>fromBits != 0 {
			return nil, fmt.Errorf("bch: convertBits overflow")
		}
		acc = (acc << fromBits) | uint32(value)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, byte((acc>>bits)&uint32(maxv)))
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte((acc<<(toBits-bits))&uint32(maxv)))
		}
	} else if bits >= fromBits || byte((acc<<(toBits-bits))&uint32(maxv)) != 0 {
		return nil, fmt.Errorf("bch: convertBits padding")
	}
	return ret, nil
}
