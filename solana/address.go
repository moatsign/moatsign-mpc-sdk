package solana

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/mr-tron/base58"
)

// AddressFromPubKey returns the base58 Solana address for a 32-byte Ed25519 pubkey.
func AddressFromPubKey(pub []byte) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("solana: pubkey length %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	return base58.Encode(pub), nil
}

// DecodeAddress decodes a base58 Solana address into a 32-byte pubkey.
func DecodeAddress(addr string) ([]byte, error) {
	raw, err := base58.Decode(addr)
	if err != nil {
		return nil, fmt.Errorf("solana: decode address: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("solana: address decoded length %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return raw, nil
}

// DecodeBlockhash decodes a base58 recent blockhash into 32 bytes.
func DecodeBlockhash(s string) ([]byte, error) {
	raw, err := base58.Decode(s)
	if err != nil {
		return nil, fmt.Errorf("solana: decode blockhash: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("solana: blockhash length %d, want 32", len(raw))
	}
	return raw, nil
}

// EncodeBlockhash encodes a 32-byte blockhash as base58.
func EncodeBlockhash(h []byte) (string, error) {
	if len(h) != 32 {
		return "", fmt.Errorf("solana: blockhash length %d, want 32", len(h))
	}
	return base58.Encode(h), nil
}

// EncodeTxBase64 encodes a wire transaction for sendTransaction RPC.
func EncodeTxBase64(raw []byte) string {
	return base64.StdEncoding.EncodeToString(raw)
}

// DecodeTxBase64 decodes a base64 wire transaction.
func DecodeTxBase64(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("solana: empty transaction")
	}
	return raw, nil
}
