package filecoin

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// SignedTxWire persists the signed object accepted by Filecoin.MpoolPush.
// It contains the signature and does not require node-side signing.
type SignedTxWire struct {
	SignedMessage json.RawMessage `json:"signed_message"`
	CIDHex        string          `json:"cid_hex"`
}

// EncodeSignedTxWire encodes signed message material for broadcasting.
func EncodeSignedTxWire(st SignedMessageV1) (string, error) {
	if len(st.PushJSON) == 0 || len(st.MessageCID) == 0 {
		return "", fmt.Errorf("filecoin signed wire: incomplete signed message")
	}
	raw, err := json.Marshal(SignedTxWire{
		SignedMessage: st.PushJSON,
		CIDHex:        hex.EncodeToString(st.MessageCID),
	})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// DecodeSignedTxWire parses persisted signed message material.
func DecodeSignedTxWire(s string) (SignedTxWire, error) {
	var wire SignedTxWire
	if err := json.Unmarshal([]byte(s), &wire); err != nil {
		return SignedTxWire{}, fmt.Errorf("filecoin signed wire: %w", err)
	}
	if len(wire.SignedMessage) == 0 || strings.TrimSpace(wire.CIDHex) == "" {
		return SignedTxWire{}, fmt.Errorf("filecoin signed wire: incomplete")
	}
	if _, err := hex.DecodeString(strings.TrimSpace(wire.CIDHex)); err != nil {
		return SignedTxWire{}, fmt.Errorf("filecoin signed wire: cid_hex: %w", err)
	}
	return wire, nil
}
