package kaspa

import (
	"encoding/hex"
	"fmt"
)

const (
	opData33          = 0x21
	opCheckSigECDSA   = 0xab
	opData65          = 0x41
	scriptVersionP2PK = uint16(0)
)

// scriptPublicKeyFromAddress decodes an ECDSA address into a version-0 P2PK locking script.
func scriptPublicKeyFromAddress(addr string) ([]byte, error) {
	if err := ValidateAddress(addr); err != nil {
		return nil, err
	}
	_, payload, _, err := decodeBech32(addr)
	if err != nil {
		return nil, err
	}
	script := make([]byte, 0, 35)
	script = append(script, opData33)
	script = append(script, payload...)
	script = append(script, opCheckSigECDSA)
	return script, nil
}

// ScriptPublicKeyHexFromAddress returns the hexadecimal input locking script for an address.
func ScriptPublicKeyHexFromAddress(addr string) (string, error) {
	return scriptPublicKeyHexFromAddress(addr)
}

func scriptPublicKeyHexFromAddress(addr string) (string, error) {
	script, err := scriptPublicKeyFromAddress(addr)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(script), nil
}

func parseScriptPublicKeyHex(hexStr string) ([]byte, error) {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("kaspa: script_public_key_hex: %w", err)
	}
	return b, nil
}
