package filecoin

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/blake2b"
)

// SignedMessageV1 contains encoded message bytes, CID, signature, and push payload.
type SignedMessageV1 struct {
	MessageCBOR   []byte
	MessageCID    []byte
	SignatureType int
	Signature     []byte // 65-byte R||S||V
	// PushJSON is the signed message object accepted as the single MpoolPush parameter.
	PushJSON []byte
}

// SignTypedPlanV1 validates the plan and key binding and signs BLAKE2b-256 of its CID bytes.
// It returns a local type-1 secp256k1 signature and does not call node signing APIs.
func SignTypedPlanV1(priv []byte, plan TypedPlanV1) (SignedMessageV1, error) {
	if err := ValidatePlan(plan); err != nil {
		return SignedMessageV1{}, err
	}
	if len(priv) != 32 {
		return SignedMessageV1{}, fmt.Errorf("filecoin plan: priv key must be 32 bytes")
	}
	key := secp256k1.PrivKeyFromBytes(priv)
	pub := key.PubKey().SerializeUncompressed()
	if !strings.EqualFold(hex.EncodeToString(pub), plan.SigningPubKey) {
		return SignedMessageV1{}, fmt.Errorf("filecoin plan: signing_pub_key does not match provided private key")
	}

	msg, err := MessageFromPlan(plan)
	if err != nil {
		return SignedMessageV1{}, err
	}
	raw, err := msg.SerializeCBOR()
	if err != nil {
		return SignedMessageV1{}, err
	}
	cidBytes, err := msg.MessageCIDBytes()
	if err != nil {
		return SignedMessageV1{}, err
	}
	digest := blake2b.Sum256(cidBytes)
	compact := ecdsa.SignCompact(key, digest[:], false)
	if len(compact) != 65 {
		return SignedMessageV1{}, fmt.Errorf("filecoin plan: unexpected compact sig len %d", len(compact))
	}
	sig := make([]byte, 65)
	copy(sig[0:64], compact[1:65])
	sig[64] = compact[0] - 27

	push, err := marshalMpoolPushJSON(msg, sig)
	if err != nil {
		return SignedMessageV1{}, err
	}
	return SignedMessageV1{
		MessageCBOR:   raw,
		MessageCID:    cidBytes,
		SignatureType: SignatureTypeSecp256k1,
		Signature:     sig,
		PushJSON:      push,
	}, nil
}

func marshalMpoolPushJSON(msg UnsignedMessage, sig []byte) ([]byte, error) {
	type sigObj struct {
		Type byte   `json:"Type"`
		Data string `json:"Data"`
	}
	type msgObj struct {
		Version    uint64 `json:"Version"`
		To         string `json:"To"`
		From       string `json:"From"`
		Nonce      uint64 `json:"Nonce"`
		Value      string `json:"Value"`
		GasLimit   int64  `json:"GasLimit"`
		GasFeeCap  string `json:"GasFeeCap"`
		GasPremium string `json:"GasPremium"`
		Method     uint64 `json:"Method"`
		Params     string `json:"Params"`
	}
	type signed struct {
		Message   msgObj `json:"Message"`
		Signature sigObj `json:"Signature"`
	}
	body := signed{
		Message: msgObj{
			Version: msg.Version, To: msg.To, From: msg.From, Nonce: msg.Nonce,
			Value: msg.Value.String(), GasLimit: msg.GasLimit,
			GasFeeCap: msg.GasFeeCap.String(), GasPremium: msg.GasPremium.String(),
			Method: msg.Method, Params: "",
		},
		Signature: sigObj{Type: SignatureTypeSecp256k1, Data: base64.StdEncoding.EncodeToString(sig)},
	}
	return json.Marshal(body)
}
