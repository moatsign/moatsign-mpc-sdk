package conflux

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// SignedTxV1 contains unsigned fields, signature components, and signed RLP.
type SignedTxV1 struct {
	UnsignedRLP []byte
	Digest      [32]byte
	V           byte
	R           *big.Int
	S           *big.Int
	RawRLP      []byte // Complete signed RLP including v, r, and s.
}

// SignTypedPlanV1 validates the plan and key binding, then signs its unsigned RLP hash.
// The signed Core Space transaction uses a recovery ID of 0 or 1.
func SignTypedPlanV1(priv []byte, plan TypedPlanV1) (SignedTxV1, error) {
	if err := ValidatePlan(plan); err != nil {
		return SignedTxV1{}, err
	}
	if len(priv) != 32 {
		return SignedTxV1{}, fmt.Errorf("conflux plan: priv key must be 32 bytes")
	}
	key := secp256k1.PrivKeyFromBytes(priv)
	pub := key.PubKey().SerializeUncompressed()
	if !strings.EqualFold(hex.EncodeToString(pub), plan.SigningPubKey) {
		return SignedTxV1{}, fmt.Errorf("conflux plan: signing_pub_key does not match provided private key")
	}

	tx, err := TxFromPlan(plan)
	if err != nil {
		return SignedTxV1{}, err
	}
	unsigned, err := tx.EncodeRLP()
	if err != nil {
		return SignedTxV1{}, err
	}
	digest, err := tx.Digest()
	if err != nil {
		return SignedTxV1{}, err
	}
	compact := ecdsa.SignCompact(key, digest[:], false)
	if len(compact) != 65 {
		return SignedTxV1{}, fmt.Errorf("conflux plan: unexpected compact sig len %d", len(compact))
	}
	v := compact[0] - 27
	if v > 1 {
		return SignedTxV1{}, fmt.Errorf("conflux plan: unexpected recovery id %d", v)
	}
	r := new(big.Int).SetBytes(compact[1:33])
	s := new(big.Int).SetBytes(compact[33:65])
	raw, err := EncodeSignedRLP(tx, v, r, s)
	if err != nil {
		return SignedTxV1{}, err
	}
	return SignedTxV1{
		UnsignedRLP: unsigned,
		Digest:      digest,
		V:           v,
		R:           r,
		S:           s,
		RawRLP:      raw,
	}, nil
}
