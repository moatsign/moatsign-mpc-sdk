package conflux

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/ethereum/go-ethereum/rlp"
)

const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
	NativeInputID   = "0"
)

// SigningInput is one Core Space digest.
type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Path           string
	Scheme         string
	PayloadKind    string
}

// Prepared is the Prepare result.
type Prepared struct {
	Inputs         []SigningInput
	ExpectedSender string
	To             string
	ValueDrip      string
	ChainID        string
}

// Signature binds an eth-style 65-byte r||s||v signature.
type Signature struct {
	InputID string
	Sig     []byte
}

// TransferPlan is the MPC frozen plan alias.
type TransferPlan = TypedPlanV1

// Prepare validates a Core Space plan and returns the Keccak digest of unsigned RLP.
func Prepare(plan TypedPlanV1) (Prepared, error) {
	if err := ValidatePlan(plan); err != nil {
		return Prepared{}, err
	}
	tx, err := TxFromPlan(plan)
	if err != nil {
		return Prepared{}, err
	}
	digest, err := tx.Digest()
	if err != nil {
		return Prepared{}, err
	}
	from := strings.TrimSpace(plan.FromAddress)
	return Prepared{
		Inputs: []SigningInput{{
			InputID: NativeInputID, Payload: digest[:], ExpectedSender: from,
			Path: plan.Path, Scheme: SchemeSecp256k1, PayloadKind: PayloadDigest,
		}},
		ExpectedSender: from, To: strings.TrimSpace(plan.ToAddress),
		ValueDrip: plan.ValueDrip, ChainID: plan.ChainID,
	}, nil
}

// Assemble attaches the eth-style signature and returns signed RLP bytes.
func Assemble(plan TypedPlanV1, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("conflux: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("conflux: signature inputID %q want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := hex.DecodeString(plan.SigningPubKey)
	if err != nil || len(pub) != 65 {
		return nil, fmt.Errorf("conflux: signing_pub_key")
	}
	if err := verifyDigest(pub, prepared.Inputs[0].Payload, signatures[0].Sig); err != nil {
		return nil, err
	}
	sig := signatures[0].Sig
	if len(sig) != 65 || sig[64] > 1 {
		return nil, fmt.Errorf("conflux: recovery id")
	}
	if err := checkLowS(sig[32:64]); err != nil {
		return nil, err
	}
	tx, err := TxFromPlan(plan)
	if err != nil {
		return nil, err
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	return EncodeSignedRLP(tx, sig[64], r, s)
}

// VerifySigned checks signed RLP against the frozen plan.
func VerifySigned(raw []byte, plan TypedPlanV1) error {
	if len(raw) == 0 {
		return errors.New("conflux: empty signed transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	tx, err := TxFromPlan(plan)
	if err != nil {
		return err
	}
	v, r, s, err := parseSignedRLP(raw)
	if err != nil {
		return err
	}
	pub, err := hex.DecodeString(plan.SigningPubKey)
	if err != nil {
		return err
	}
	sig65 := make([]byte, 65)
	copy(sig65[:32], pad32(r.Bytes()))
	copy(sig65[32:64], pad32(s.Bytes()))
	sig65[64] = v
	if err := verifyDigest(pub, prepared.Inputs[0].Payload, sig65); err != nil {
		return err
	}
	rebuild, err := EncodeSignedRLP(tx, v, r, s)
	if err != nil {
		return err
	}
	if !bytesEqual(rebuild, raw) {
		return fmt.Errorf("conflux: signed rlp mismatch")
	}
	return nil
}

// AddressFromUncompressed encodes CIP-37 for network (testnet→cfxtest).
func AddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	testnet, err := networkIsTest(network)
	if err != nil {
		return "", err
	}
	return AddressFromUncompressedPubkey(uncompressed, testnet)
}

func networkIsTest(network string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "mainnet", "cfx", "conflux", "conflux_mainnet", "conflux_core":
		return false, nil
	case "testnet", "cfxtest", "conflux_testnet", "conflux_core_testnet":
		return true, nil
	default:
		if network == "1" || network == fmt.Sprintf("%d", NetworkIDTest) {
			return true, nil
		}
		if network == "1029" || network == fmt.Sprintf("%d", NetworkIDMain) {
			return false, nil
		}
		return false, fmt.Errorf("conflux: unsupported network %q", network)
	}
}

func parseSignedRLP(raw []byte) (byte, *big.Int, *big.Int, error) {
	var outer []rlp.RawValue
	if err := rlp.DecodeBytes(raw, &outer); err != nil {
		return 0, nil, nil, fmt.Errorf("conflux: decode signed rlp: %w", err)
	}
	if len(outer) != 4 {
		return 0, nil, nil, fmt.Errorf("conflux: unexpected signed list len %d", len(outer))
	}
	var v uint64
	if err := rlp.DecodeBytes(outer[1], &v); err != nil {
		return 0, nil, nil, fmt.Errorf("conflux: v: %w", err)
	}
	if v > 1 {
		return 0, nil, nil, fmt.Errorf("conflux: v=%d", v)
	}
	var rBytes, sBytes []byte
	if err := rlp.DecodeBytes(outer[2], &rBytes); err != nil {
		return 0, nil, nil, fmt.Errorf("conflux: r: %w", err)
	}
	if err := rlp.DecodeBytes(outer[3], &sBytes); err != nil {
		return 0, nil, nil, fmt.Errorf("conflux: s: %w", err)
	}
	return byte(v), new(big.Int).SetBytes(rBytes), new(big.Int).SetBytes(sBytes), nil
}

var halfOrder *big.Int

func init() {
	halfOrder, _ = new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
}

func checkLowS(s []byte) error {
	si := new(big.Int).SetBytes(s)
	if si.Sign() <= 0 {
		return errors.New("conflux: empty S")
	}
	if si.Cmp(halfOrder) > 0 {
		return errors.New("conflux: high-S signature rejected")
	}
	return nil
}

func verifyDigest(pubUncompressed, digest, sig65 []byte) error {
	if len(digest) != 32 {
		return errors.New("conflux: digest must be 32 bytes")
	}
	if len(sig65) != 65 {
		return fmt.Errorf("conflux: signature must be 65 bytes, got %d", len(sig65))
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return err
	}
	pub, err := btcec.ParsePubKey(pubUncompressed)
	if err != nil {
		return err
	}
	var rMod, sMod btcec.ModNScalar
	if overflow := rMod.SetByteSlice(sig65[:32]); overflow {
		return errors.New("conflux: R overflows")
	}
	if overflow := sMod.SetByteSlice(sig65[32:64]); overflow {
		return errors.New("conflux: S overflows")
	}
	sig := ecdsa.NewSignature(&rMod, &sMod)
	if !sig.Verify(digest, pub) {
		return errors.New("conflux: signature does not verify")
	}
	return nil
}

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	if len(b) > 32 {
		copy(out, b[len(b)-32:])
		return out
	}
	copy(out[32-len(b):], b)
	return out
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
