package sui

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/blake2b"
)

// intentTransactionData is TransactionData / Scope::TransactionData / version 0.
var intentTransactionData = []byte{0, 0, 0}

// IntentDigest returns BLAKE2b-256(intent || TransactionData BCS).
func IntentDigest(txBytes []byte) ([]byte, error) {
	h, err := blake2b.New256(nil)
	if err != nil {
		return nil, err
	}
	if _, err := h.Write(intentTransactionData); err != nil {
		return nil, err
	}
	if _, err := h.Write(txBytes); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// IntentDigestOfPlan validates the plan, encodes BCS, and returns the intent digest.
func IntentDigestOfPlan(plan TransferPlan) ([]byte, []byte, error) {
	txBytes, err := EncodeTransactionDataBCS(plan)
	if err != nil {
		return nil, nil, err
	}
	digest, err := IntentDigest(txBytes)
	if err != nil {
		return nil, nil, err
	}
	return digest, txBytes, nil
}

// SerializeSignature packs the Ed25519 flag + signature + public key for RPC.
func SerializeSignature(sig, pub []byte) ([]byte, error) {
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("sui: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("sui: pubkey len %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	out := make([]byte, 0, 1+64+32)
	out = append(out, 0x00)
	out = append(out, sig...)
	out = append(out, pub...)
	return out, nil
}

// ParseSerializedSignature unpacks flag||sig||pub.
func ParseSerializedSignature(raw []byte) (sig, pub []byte, err error) {
	if len(raw) != 1+ed25519.SignatureSize+ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("sui: serialized signature len %d", len(raw))
	}
	if raw[0] != 0x00 {
		return nil, nil, fmt.Errorf("sui: signature flag %#x, want 0x00 (ed25519)", raw[0])
	}
	sig = append([]byte(nil), raw[1:65]...)
	pub = append([]byte(nil), raw[65:]...)
	return sig, pub, nil
}

func verifyIntent(pub, digest, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("sui: pubkey len %d", len(pub))
	}
	if len(digest) != 32 {
		return fmt.Errorf("sui: intent digest len %d", len(digest))
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("sui: signature len %d", len(sig))
	}
	if !ed25519.Verify(pub, digest, sig) {
		return fmt.Errorf("sui: ed25519 verify failed")
	}
	return nil
}

func pubKeyHex(pub []byte) string {
	return hex.EncodeToString(pub)
}
