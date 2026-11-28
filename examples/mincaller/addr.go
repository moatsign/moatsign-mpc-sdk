package main

import (
	"fmt"

	"github.com/ethereum/go-ethereum/crypto"
)

func evmAddressHex(pub []byte) (string, error) {
	pk, err := crypto.UnmarshalPubkey(pub)
	if err != nil {
		return "", fmt.Errorf("pubkey: %w", err)
	}
	return crypto.PubkeyToAddress(*pk).Hex(), nil
}
