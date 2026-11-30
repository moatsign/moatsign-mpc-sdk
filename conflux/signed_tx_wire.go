package conflux

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// SignedTxWire persists signed Core Space transaction material.
// RawRLPHex is the 0x-prefixed signed RLP accepted by cfx_sendRawTransaction.
type SignedTxWire struct {
	RawRLPHex string `json:"raw_rlp_hex"`
}

// EncodeSignedTxWire encodes signed transaction material for broadcasting.
func EncodeSignedTxWire(st SignedTxV1) (string, error) {
	if len(st.RawRLP) == 0 {
		return "", fmt.Errorf("conflux signed wire: empty RawRLP")
	}
	raw, err := json.Marshal(SignedTxWire{
		RawRLPHex: "0x" + hex.EncodeToString(st.RawRLP),
	})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// DecodeSignedTxWire parses persisted signed transaction material.
func DecodeSignedTxWire(s string) (SignedTxWire, error) {
	var wire SignedTxWire
	if err := json.Unmarshal([]byte(s), &wire); err != nil {
		return SignedTxWire{}, fmt.Errorf("conflux signed wire: %w", err)
	}
	hexStr := strings.TrimSpace(wire.RawRLPHex)
	if hexStr == "" {
		return SignedTxWire{}, fmt.Errorf("conflux signed wire: empty raw_rlp_hex")
	}
	if !strings.HasPrefix(strings.ToLower(hexStr), "0x") {
		return SignedTxWire{}, fmt.Errorf("conflux signed wire: raw_rlp_hex must be 0x-prefixed")
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(hexStr), "0x")); err != nil {
		return SignedTxWire{}, fmt.Errorf("conflux signed wire: raw_rlp_hex: %w", err)
	}
	wire.RawRLPHex = hexStr
	return wire, nil
}
