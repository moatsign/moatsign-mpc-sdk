package btc

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

const sequenceRBF = uint32(0xfffffffd)

// Prepare validates a frozen P2WPKH plan and returns one BIP-143 sighash per input.
func Prepare(plan TransferPlan) (Prepared, error) {
	tx, _, fee, params, err := buildTx(plan)
	if err != nil {
		return Prepared{}, err
	}
	fetcher := prevFetcher(plan, params)
	sigHashes := txscript.NewTxSigHashes(tx, fetcher)

	inputs := make([]SigningInput, len(plan.Inputs))
	for i, in := range plan.Inputs {
		pkScript, err := payToAddrScript(in.SourceAddress, params)
		if err != nil {
			return Prepared{}, err
		}
		digest, err := txscript.CalcWitnessSigHash(pkScript, sigHashes, txscript.SigHashAll, tx, i, in.ValueSats)
		if err != nil {
			return Prepared{}, fmt.Errorf("btc: sighash input %d: %w", i, err)
		}
		inputs[i] = SigningInput{
			InputID:        fmt.Sprintf("%d", i),
			Payload:        digest,
			ExpectedSender: strings.TrimSpace(in.SourceAddress),
			Path:           in.Path,
			Scheme:         SchemeSecp256k1,
			PayloadKind:    PayloadDigest,
		}
	}
	return Prepared{
		Inputs:        inputs,
		Recipient:     strings.TrimSpace(plan.RecipientAddress),
		TargetSats:    plan.TargetSats,
		ChangeAddress: strings.TrimSpace(plan.ChangeAddress),
		ChangeSats:    plan.ChangeSats,
		FeeSats:       fee,
	}, nil
}

// Assemble attaches signatures matched by order and inputID, returning the
// serialized witness transaction bytes suitable for sendrawtransaction.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != len(prepared.Inputs) {
		return nil, fmt.Errorf("btc: signature count %d, want %d", len(signatures), len(prepared.Inputs))
	}
	tx, pubs, _, _, err := buildTx(plan)
	if err != nil {
		return nil, err
	}
	for i, in := range prepared.Inputs {
		if signatures[i].InputID != in.InputID {
			return nil, fmt.Errorf("btc: signature inputID at %d: got %q want %q", i, signatures[i].InputID, in.InputID)
		}
		sig := signatures[i].Sig
		if err := verifyDigest(pubs[i], in.Payload, sig); err != nil {
			return nil, fmt.Errorf("btc: input %d: %w", i, err)
		}
		witSig, err := ethSigToWitness(sig)
		if err != nil {
			return nil, fmt.Errorf("btc: input %d: %w", i, err)
		}
		tx.TxIn[i].Witness = wire.TxWitness{witSig, pubs[i]}
	}
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// VerifySigned checks each input witness recovers the plan's compressed pubkey
// and that the serialized tx matches the frozen amounts / addresses.
func VerifySigned(rawTx []byte, plan TransferPlan) error {
	if len(rawTx) == 0 {
		return errors.New("btc: empty raw transaction")
	}
	if _, err := Prepare(plan); err != nil {
		return err
	}
	tx, pubs, _, params, err := buildTx(plan)
	if err != nil {
		return err
	}
	got := wire.NewMsgTx(wire.TxVersion)
	if err := got.Deserialize(bytes.NewReader(rawTx)); err != nil {
		return fmt.Errorf("btc: decode raw tx: %w", err)
	}
	if got.Version != 2 {
		return fmt.Errorf("btc: unexpected tx version %d", got.Version)
	}
	if len(got.TxIn) != len(plan.Inputs) {
		return fmt.Errorf("btc: input count %d, want %d", len(got.TxIn), len(plan.Inputs))
	}
	if len(got.TxOut) != len(tx.TxOut) {
		return fmt.Errorf("btc: output count %d, want %d", len(got.TxOut), len(tx.TxOut))
	}
	for i := range got.TxOut {
		if got.TxOut[i].Value != tx.TxOut[i].Value || !bytes.Equal(got.TxOut[i].PkScript, tx.TxOut[i].PkScript) {
			return fmt.Errorf("btc: output %d mismatch", i)
		}
	}
	fetcher := prevFetcher(plan, params)
	for i, in := range plan.Inputs {
		if got.TxIn[i].PreviousOutPoint != tx.TxIn[i].PreviousOutPoint {
			return fmt.Errorf("btc: input %d outpoint mismatch", i)
		}
		if len(got.TxIn[i].Witness) != 2 {
			return fmt.Errorf("btc: input %d witness stack size %d", i, len(got.TxIn[i].Witness))
		}
		if !bytes.Equal(got.TxIn[i].Witness[1], pubs[i]) {
			return fmt.Errorf("btc: input %d witness pubkey mismatch", i)
		}
		pkScript, err := payToAddrScript(in.SourceAddress, params)
		if err != nil {
			return err
		}
		vm, err := txscript.NewEngine(pkScript, got, i, txscript.StandardVerifyFlags, nil, txscript.NewTxSigHashes(got, fetcher), in.ValueSats, fetcher)
		if err != nil {
			return fmt.Errorf("btc: input %d script engine: %w", i, err)
		}
		if err := vm.Execute(); err != nil {
			return fmt.Errorf("btc: input %d script verify: %w", i, err)
		}
	}
	return nil
}

// TxID returns the bitcoin display txid (reversed double-SHA256 of the
// non-witness serialization) for a serialized witness transaction.
func TxID(rawTx []byte) (string, error) {
	tx := wire.NewMsgTx(wire.TxVersion)
	if err := tx.Deserialize(bytes.NewReader(rawTx)); err != nil {
		return "", err
	}
	return tx.TxHash().String(), nil
}

func buildTx(plan TransferPlan) (*wire.MsgTx, [][]byte, int64, *chaincfg.Params, error) {
	params, err := netParams(plan.Network)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, nil, 0, nil, errors.New("btc: plan requires at least one input")
	}
	if plan.TargetSats <= 0 {
		return nil, nil, 0, nil, errors.New("btc: target_sats must be positive")
	}
	dust := plan.DustSats
	if dust <= 0 {
		dust = DefaultDustSats
	}
	if plan.ChangeSats < 0 {
		return nil, nil, 0, nil, errors.New("btc: change_sats must be non-negative")
	}
	if plan.ChangeSats > 0 {
		if plan.ChangeSats < dust {
			return nil, nil, 0, nil, errors.New("btc: change below dust")
		}
		if strings.TrimSpace(plan.ChangeAddress) == "" {
			return nil, nil, 0, nil, errors.New("btc: change address required when change_sats > 0")
		}
		if strings.TrimSpace(plan.ChangeAddress) == strings.TrimSpace(plan.RecipientAddress) {
			return nil, nil, 0, nil, errors.New("btc: recipient and change address must differ")
		}
	}

	var inputTotal int64
	seen := make(map[string]struct{}, len(plan.Inputs))
	pubs := make([][]byte, len(plan.Inputs))
	tx := wire.NewMsgTx(2)
	tx.LockTime = 0

	for i, in := range plan.Inputs {
		if in.ValueSats <= 0 {
			return nil, nil, 0, nil, fmt.Errorf("btc: input %d value must be positive", i)
		}
		pub, err := decodeCompressedPubHex(in.PubKeyCompressedHex)
		if err != nil {
			return nil, nil, 0, nil, fmt.Errorf("btc: input %d: %w", i, err)
		}
		addr, err := P2WPKHAddress(pub, plan.Network)
		if err != nil {
			return nil, nil, 0, nil, err
		}
		if strings.TrimSpace(in.SourceAddress) != addr {
			return nil, nil, 0, nil, fmt.Errorf("btc: input %d source address %s does not match pubkey (%s)", i, in.SourceAddress, addr)
		}
		if _, _, err := decodeP2WPKH(in.SourceAddress, params); err != nil {
			return nil, nil, 0, nil, fmt.Errorf("btc: input %d: %w", i, err)
		}
		key := strings.ToLower(strings.TrimSpace(in.TxID)) + ":" + fmt.Sprintf("%d", in.Vout)
		if _, ok := seen[key]; ok {
			return nil, nil, 0, nil, fmt.Errorf("btc: duplicate outpoint %s", key)
		}
		seen[key] = struct{}{}
		hash, err := chainhash.NewHashFromStr(strings.TrimSpace(in.TxID))
		if err != nil {
			return nil, nil, 0, nil, fmt.Errorf("btc: input %d txid: %w", i, err)
		}
		tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(hash, in.Vout), nil, nil))
		tx.TxIn[i].Sequence = sequenceRBF
		pubs[i] = pub
		inputTotal += in.ValueSats
	}

	recipScript, err := payToAddrScript(plan.RecipientAddress, params)
	if err != nil {
		return nil, nil, 0, nil, fmt.Errorf("btc: recipient: %w", err)
	}
	tx.AddTxOut(wire.NewTxOut(plan.TargetSats, recipScript))
	outputTotal := plan.TargetSats
	if plan.ChangeSats > 0 {
		changeScript, err := payToAddrScript(plan.ChangeAddress, params)
		if err != nil {
			return nil, nil, 0, nil, fmt.Errorf("btc: change: %w", err)
		}
		tx.AddTxOut(wire.NewTxOut(plan.ChangeSats, changeScript))
		outputTotal += plan.ChangeSats
	}
	if outputTotal > inputTotal {
		return nil, nil, 0, nil, errors.New("btc: outputs exceed inputs")
	}
	fee := inputTotal - outputTotal
	if fee <= 0 {
		return nil, nil, 0, nil, errors.New("btc: fee must be positive")
	}
	if plan.FeeSats != 0 && plan.FeeSats != fee {
		return nil, nil, 0, nil, fmt.Errorf("btc: fee_sats %d does not match inputs-outputs %d", plan.FeeSats, fee)
	}
	return tx, pubs, fee, params, nil
}

func prevFetcher(plan TransferPlan, params *chaincfg.Params) *txscript.MultiPrevOutFetcher {
	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	for _, in := range plan.Inputs {
		hash, err := chainhash.NewHashFromStr(strings.TrimSpace(in.TxID))
		if err != nil {
			continue
		}
		pkScript, err := payToAddrScript(in.SourceAddress, params)
		if err != nil {
			continue
		}
		fetcher.AddPrevOut(wire.OutPoint{Hash: *hash, Index: in.Vout}, &wire.TxOut{
			Value:    in.ValueSats,
			PkScript: pkScript,
		})
	}
	return fetcher
}

// CompressedPubKeyHex returns hex of the compressed form of a SEC1 pubkey.
func CompressedPubKeyHex(raw []byte) (string, error) {
	comp, err := compressPubKey(raw)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(comp), nil
}
