package ckb

import (
	"encoding/hex"
	"fmt"
	"strings"

	blake2bsimd "github.com/minio/blake2b-simd"
)

const (
	// HRPMainnet and HRPTestnet are the full-address network prefixes.
	HRPMainnet = "ckb"
	// HRPTestnet is the testnet full-address prefix.
	HRPTestnet = "ckt"

	formatTypeFull byte = 0x00
	hashTypeType   byte = 0x01

	// AddressEncoding identifies supported CKB address encoding.
	AddressEncoding = AddressEncodingBech32m
)

// Secp256k1Blake160SighashAllTypeHash identifies the secp256k1_blake160 system lock.
var Secp256k1Blake160SighashAllTypeHash = mustDecodeHex32("9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8")

// Blake160 returns the first 20 bytes of the personalized CKB BLAKE2b-256 hash.
func Blake160(msg []byte) ([]byte, error) {
	sum, err := blake256CKB(msg)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 20)
	copy(out, sum[:20])
	return out, nil
}

// blake256CKB uses the ckb-default-hash personalization required by CKB lock scripts.
func blake256CKB(msg []byte) ([]byte, error) {
	h, err := blake2bsimd.New(&blake2bsimd.Config{Size: 32, Person: []byte("ckb-default-hash")})
	if err != nil {
		return nil, fmt.Errorf("ckb: blake2b init: %w", err)
	}
	if _, err := h.Write(msg); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// SecpBlake160AddressFromCompressedPubkey encodes a compressed key as a full address.
// Testnet addresses use ckt; mainnet addresses use ckb.
func SecpBlake160AddressFromCompressedPubkey(compressed []byte, testnet bool) (string, error) {
	if len(compressed) != 33 {
		return "", fmt.Errorf("ckb: compressed pubkey len %d", len(compressed))
	}
	if compressed[0] != 0x02 && compressed[0] != 0x03 {
		return "", fmt.Errorf("ckb: compressed pubkey prefix 0x%02x", compressed[0])
	}
	args, err := Blake160(compressed)
	if err != nil {
		return "", err
	}
	payload := make([]byte, 0, 1+32+1+20)
	payload = append(payload, formatTypeFull)
	payload = append(payload, Secp256k1Blake160SighashAllTypeHash...)
	payload = append(payload, hashTypeType)
	payload = append(payload, args...)
	hrp := HRPMainnet
	if testnet {
		hrp = HRPTestnet
	}
	conv, err := convertBits(payload, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("ckb: convert bits: %w", err)
	}
	return bechEncodeM(hrp, conv)
}

// FullAddress contains the decoded lock-script components of a full address.
type FullAddress struct {
	HRP      string
	CodeHash []byte
	HashType string // "type" | "data" | …
	Args     []byte
}

// DecodeFullAddress validates and decodes a supported ckb or ckt full address.
func DecodeFullAddress(addr string) (FullAddress, error) {
	a := strings.TrimSpace(addr)
	if a == "" {
		return FullAddress{}, fmt.Errorf("ckb: empty address")
	}
	hrp, data, err := bechDecodeM(a)
	if err != nil {
		return FullAddress{}, fmt.Errorf("ckb: bech32m decode: %w", err)
	}
	switch strings.ToLower(hrp) {
	case HRPMainnet, HRPTestnet:
	default:
		return FullAddress{}, fmt.Errorf("ckb: unsupported address hrp %q", hrp)
	}
	payload, err := convertBits(data, 5, 8, false)
	if err != nil {
		return FullAddress{}, fmt.Errorf("ckb: convert bits: %w", err)
	}
	if len(payload) < 1+32+1+20 {
		return FullAddress{}, fmt.Errorf("ckb: payload too short (%d)", len(payload))
	}
	if payload[0] != formatTypeFull {
		return FullAddress{}, fmt.Errorf("ckb: legacy/short address is not accepted for new allocation")
	}
	codeHash := append([]byte(nil), payload[1:33]...)
	hashTypeByte := payload[33]
	args := append([]byte(nil), payload[34:]...)
	if hashTypeByte != hashTypeType {
		return FullAddress{}, fmt.Errorf("ckb: unsupported hash_type 0x%02x", hashTypeByte)
	}
	if len(args) != 20 {
		return FullAddress{}, fmt.Errorf("ckb: args length %d (want blake160=20)", len(args))
	}
	if hex.EncodeToString(codeHash) != hex.EncodeToString(Secp256k1Blake160SighashAllTypeHash) {
		return FullAddress{}, fmt.Errorf("ckb: lock codeHash is not secp256k1_blake160_sighash_all")
	}
	return FullAddress{HRP: strings.ToLower(hrp), CodeHash: codeHash, HashType: "type", Args: args}, nil
}

// ValidateAddress accepts only format-0 full addresses using the supported secp256k1_blake160 lock.
func ValidateAddress(addr string) error {
	_, err := DecodeFullAddress(addr)
	return err
}

func mustDecodeHex32(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic("ckb: bad type hash hex")
	}
	return b
}
