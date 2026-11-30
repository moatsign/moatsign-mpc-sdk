package bch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"golang.org/x/crypto/ripemd160"
)

const (
	sighashAllForkID = byte(0x41)
	bchForkID        = uint32(0)
	legacyTxVersion  = uint32(1)
)

// Prepare validates a frozen P2PKH plan and returns classic SIGHASH_ALL digests.
func Prepare(plan TransferPlan) (Prepared, error) {
	tx, pubs, fee, err := buildTx(plan)
	if err != nil {
		return Prepared{}, err
	}
	inputs := make([]SigningInput, len(plan.Inputs))
	for i, in := range plan.Inputs {
		pubHash := hash160Bytes(pubs[i])
		digest := tx.forkIDDigest(i, in.ValueSats, pubHash)
		inputs[i] = SigningInput{
			InputID:        fmt.Sprintf("%d", i),
			Payload:        digest[:],
			ExpectedSender: strings.TrimSpace(in.SourceAddress),
			Path:           in.Path,
			Scheme:         SchemeSecp256k1,
			PayloadKind:    PayloadDigest,
		}
	}
	return Prepared{
		Inputs: inputs, Recipient: strings.TrimSpace(plan.RecipientAddress),
		TargetSats: plan.TargetSats, ChangeAddress: strings.TrimSpace(plan.ChangeAddress),
		ChangeSats: plan.ChangeSats, FeeSats: fee,
	}, nil
}

// Assemble attaches eth-style signatures as scriptSigs and returns raw tx bytes.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != len(prepared.Inputs) {
		return nil, fmt.Errorf("bch: signature count %d, want %d", len(signatures), len(prepared.Inputs))
	}
	tx, pubs, _, err := buildTx(plan)
	if err != nil {
		return nil, err
	}
	for i, in := range prepared.Inputs {
		if signatures[i].InputID != in.InputID {
			return nil, fmt.Errorf("bch: signature inputID at %d: got %q want %q", i, signatures[i].InputID, in.InputID)
		}
		if err := verifyDigest(pubs[i], in.Payload, signatures[i].Sig); err != nil {
			return nil, fmt.Errorf("bch: input %d: %w", i, err)
		}
		sigPush, err := ethSigToScriptSig(signatures[i].Sig, sighashAllForkID)
		if err != nil {
			return nil, fmt.Errorf("bch: input %d: %w", i, err)
		}
		scriptSig := append(appendVarBytes(nil, sigPush), appendVarBytes(nil, pubs[i])...)
		tx.inputs[i].scriptSig = scriptSig
	}
	return tx.serialize(), nil
}

// VerifySigned checks scriptSigs recover the plan pubkeys and amounts match.
func VerifySigned(rawTx []byte, plan TransferPlan) error {
	if len(rawTx) == 0 {
		return errors.New("bch: empty raw transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	tx, pubs, _, err := buildTx(plan)
	if err != nil {
		return err
	}
	want := tx.serialize()
	// Re-assemble expected skeleton without sigs then compare structure via re-prepare.
	got, err := deserializeLegacyTx(rawTx)
	if err != nil {
		return err
	}
	if got.version != legacyTxVersion {
		return fmt.Errorf("bch: unexpected tx version %d", got.version)
	}
	if len(got.inputs) != len(plan.Inputs) || len(got.outputs) != len(tx.outputs) {
		return fmt.Errorf("bch: in/out count mismatch")
	}
	for i := range got.outputs {
		if got.outputs[i].value != tx.outputs[i].value || !bytes.Equal(got.outputs[i].script, tx.outputs[i].script) {
			return fmt.Errorf("bch: output %d mismatch", i)
		}
	}
	for i := range plan.Inputs {
		if got.inputs[i].hash != tx.inputs[i].hash || got.inputs[i].vout != tx.inputs[i].vout {
			return fmt.Errorf("bch: input %d outpoint mismatch", i)
		}
		sig, pub, err := parseScriptSig(got.inputs[i].scriptSig)
		if err != nil {
			return fmt.Errorf("bch: input %d: %w", i, err)
		}
		if !bytes.Equal(pub, pubs[i]) {
			return fmt.Errorf("bch: input %d pubkey mismatch", i)
		}
		if len(sig) < 2 || sig[len(sig)-1] != sighashAllForkID {
			return fmt.Errorf("bch: input %d sighash type", i)
		}
		// Convert DER||type back to verify via digest (use btcec ParseDER? verifyDigest needs 65-byte).
		// Reconstruct verification by parsing DER r,s and building low-S 65-byte with v=0/1 try.
		if err := verifyDERAgainstDigest(pubs[i], prepared.Inputs[i].Payload, sig[:len(sig)-1]); err != nil {
			return fmt.Errorf("bch: input %d: %w", i, err)
		}
	}
	_ = want
	return nil
}

// TxID returns display txid (reversed double-SHA256 of serialized tx).
func TxID(rawTx []byte) (string, error) {
	h := doubleSHA256(rawTx)
	reverseInPlace(h[:])
	return hex.EncodeToString(h[:]), nil
}

// P2PKHAddressFromUncompressed encodes CashAddr for network (regtest→bchtest).
func P2PKHAddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	comp, err := compressPubKey(uncompressed)
	if err != nil {
		return "", err
	}
	return P2PKHAddressForNetwork(comp, network)
}

// CompressedPubKeyHex returns hex of compressed pubkey.
func CompressedPubKeyHex(raw []byte) (string, error) {
	comp, err := compressPubKey(raw)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(comp), nil
}

func networkIsTest(network string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case NetworkMainnet, "bitcoincash", "bch", "bch_mainnet", "bitcoincash_mainnet":
		return false, nil
	case NetworkTestnet, NetworkRegtest, "bch_testnet", "bch_regtest", "bitcoincash_testnet", "bitcoincash_regtest":
		return true, nil
	default:
		return false, fmt.Errorf("bch: unsupported network %q", network)
	}
}

func buildTx(plan TransferPlan) (*p2pkhTx, [][]byte, int64, error) {
	if len(plan.Inputs) == 0 {
		return nil, nil, 0, errors.New("bch: plan requires at least one input")
	}
	if plan.TargetSats <= 0 {
		return nil, nil, 0, errors.New("bch: targetSats must be positive")
	}
	dust := plan.DustSats
	if dust <= 0 {
		dust = DefaultDustSats
	}
	if plan.ChangeSats < 0 {
		return nil, nil, 0, errors.New("bch: changeSats must be non-negative")
	}
	if _, err := prefixForNetwork(plan.Network); err != nil {
		return nil, nil, 0, err
	}
	if plan.ChangeSats > 0 {
		if plan.ChangeSats < dust {
			return nil, nil, 0, errors.New("bch: change below dust")
		}
		if strings.TrimSpace(plan.ChangeAddress) == "" {
			return nil, nil, 0, errors.New("bch: change address required when changeSats > 0")
		}
		if strings.EqualFold(strings.TrimSpace(plan.ChangeAddress), strings.TrimSpace(plan.RecipientAddress)) {
			return nil, nil, 0, errors.New("bch: recipient and change address must differ")
		}
		if err := validateAddrForNet(plan.ChangeAddress, plan.Network); err != nil {
			return nil, nil, 0, fmt.Errorf("bch: change: %w", err)
		}
	}
	if err := validateAddrForNet(plan.RecipientAddress, plan.Network); err != nil {
		return nil, nil, 0, fmt.Errorf("bch: recipient: %w", err)
	}

	tx := &p2pkhTx{lockTime: 0}
	pubs := make([][]byte, len(plan.Inputs))
	seen := map[string]struct{}{}
	var inputTotal int64
	for i, in := range plan.Inputs {
		if in.ValueSats <= 0 {
			return nil, nil, 0, fmt.Errorf("bch: input %d value must be positive", i)
		}
		pub, err := decodeCompressedPubHex(in.PubKeyCompressedHex)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("bch: input %d: %w", i, err)
		}
		addr, err := P2PKHAddressForNetwork(pub, plan.Network)
		if err != nil {
			return nil, nil, 0, err
		}
		if strings.TrimSpace(in.SourceAddress) != addr {
			return nil, nil, 0, fmt.Errorf("bch: input %d source address mismatch", i)
		}
		if err := validateAddrForNet(in.SourceAddress, plan.Network); err != nil {
			return nil, nil, 0, fmt.Errorf("bch: input %d: %w", i, err)
		}
		key := strings.ToLower(strings.TrimSpace(in.TxID)) + ":" + fmt.Sprintf("%d", in.Vout)
		if _, ok := seen[key]; ok {
			return nil, nil, 0, fmt.Errorf("bch: duplicate outpoint %s", key)
		}
		seen[key] = struct{}{}
		txid, err := decodeTxID(in.TxID)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("bch: input %d: %w", i, err)
		}
		tx.inputs = append(tx.inputs, p2pkhTxInput{hash: txid, vout: in.Vout, value: in.ValueSats, sequence: sequenceRBF})
		pubs[i] = pub
		inputTotal += in.ValueSats
	}
	recipScript, err := p2pkhScriptFromAddress(plan.RecipientAddress)
	if err != nil {
		return nil, nil, 0, err
	}
	tx.outputs = append(tx.outputs, p2pkhTxOutput{value: plan.TargetSats, script: recipScript})
	outputTotal := plan.TargetSats
	if plan.ChangeSats > 0 {
		changeScript, err := p2pkhScriptFromAddress(plan.ChangeAddress)
		if err != nil {
			return nil, nil, 0, err
		}
		tx.outputs = append(tx.outputs, p2pkhTxOutput{value: plan.ChangeSats, script: changeScript})
		outputTotal += plan.ChangeSats
	}
	if outputTotal > inputTotal {
		return nil, nil, 0, errors.New("bch: outputs exceed inputs")
	}
	fee := inputTotal - outputTotal
	if fee <= 0 {
		return nil, nil, 0, errors.New("bch: fee must be positive")
	}
	if plan.FeeSats != 0 && plan.FeeSats != fee {
		return nil, nil, 0, fmt.Errorf("bch: feeSats %d does not match inputs-outputs %d", plan.FeeSats, fee)
	}
	return tx, pubs, fee, nil
}

func validateAddrForNet(addr, network string) error {
	if err := ValidateAddress(addr); err != nil {
		return err
	}
	prefix, _, err := DecodeCashAddr(addr)
	if err != nil {
		return err
	}
	want, err := prefixForNetwork(network)
	if err != nil {
		return err
	}
	if prefix != want {
		return fmt.Errorf("bch: cashaddr prefix %q does not match network (want %q)", prefix, want)
	}
	return nil
}

type p2pkhTx struct {
	inputs   []p2pkhTxInput
	outputs  []p2pkhTxOutput
	lockTime uint32
	version  uint32
}
type p2pkhTxInput struct {
	hash      [32]byte
	vout      uint32
	value     int64
	sequence  uint32
	scriptSig []byte
}
type p2pkhTxOutput struct {
	value  int64
	script []byte
}

func (tx *p2pkhTx) serialize() []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, legacyTxVersion)
	writeVarInt(&b, uint64(len(tx.inputs)))
	for _, input := range tx.inputs {
		b.Write(input.hash[:])
		_ = binary.Write(&b, binary.LittleEndian, input.vout)
		writeVarBytes(&b, input.scriptSig)
		_ = binary.Write(&b, binary.LittleEndian, input.sequence)
	}
	writeVarInt(&b, uint64(len(tx.outputs)))
	for _, output := range tx.outputs {
		_ = binary.Write(&b, binary.LittleEndian, uint64(output.value))
		writeVarBytes(&b, output.script)
	}
	_ = binary.Write(&b, binary.LittleEndian, tx.lockTime)
	return b.Bytes()
}

func (tx *p2pkhTx) forkIDDigest(inputIndex int, valueSats int64, pubKeyHash []byte) [32]byte {
	var prevouts, sequences, outputs bytes.Buffer
	for _, input := range tx.inputs {
		prevouts.Write(input.hash[:])
		_ = binary.Write(&prevouts, binary.LittleEndian, input.vout)
		_ = binary.Write(&sequences, binary.LittleEndian, input.sequence)
	}
	for _, output := range tx.outputs {
		_ = binary.Write(&outputs, binary.LittleEndian, uint64(output.value))
		writeVarBytes(&outputs, output.script)
	}
	var preimage bytes.Buffer
	_ = binary.Write(&preimage, binary.LittleEndian, legacyTxVersion)
	prevoutsHash := doubleSHA256(prevouts.Bytes())
	sequencesHash := doubleSHA256(sequences.Bytes())
	preimage.Write(prevoutsHash[:])
	preimage.Write(sequencesHash[:])
	input := tx.inputs[inputIndex]
	preimage.Write(input.hash[:])
	_ = binary.Write(&preimage, binary.LittleEndian, input.vout)
	scriptCode := p2pkhScript(pubKeyHash)
	writeVarBytes(&preimage, scriptCode)
	_ = binary.Write(&preimage, binary.LittleEndian, uint64(valueSats))
	_ = binary.Write(&preimage, binary.LittleEndian, input.sequence)
	outputsHash := doubleSHA256(outputs.Bytes())
	preimage.Write(outputsHash[:])
	_ = binary.Write(&preimage, binary.LittleEndian, tx.lockTime)
	nHashType := uint32(sighashAllForkID) | (bchForkID << 8)
	_ = binary.Write(&preimage, binary.LittleEndian, nHashType)
	return doubleSHA256(preimage.Bytes())
}

func deserializeLegacyTx(raw []byte) (*p2pkhTx, error) {
	r := bytes.NewReader(raw)
	var version uint32
	if err := binary.Read(r, binary.LittleEndian, &version); err != nil {
		return nil, err
	}
	nIn, err := readVarInt(r)
	if err != nil {
		return nil, err
	}
	tx := &p2pkhTx{version: version}
	for i := uint64(0); i < nIn; i++ {
		var in p2pkhTxInput
		if _, err := r.Read(in.hash[:]); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &in.vout); err != nil {
			return nil, err
		}
		sig, err := readVarBytes(r)
		if err != nil {
			return nil, err
		}
		in.scriptSig = sig
		if err := binary.Read(r, binary.LittleEndian, &in.sequence); err != nil {
			return nil, err
		}
		tx.inputs = append(tx.inputs, in)
	}
	nOut, err := readVarInt(r)
	if err != nil {
		return nil, err
	}
	for i := uint64(0); i < nOut; i++ {
		var out p2pkhTxOutput
		var val uint64
		if err := binary.Read(r, binary.LittleEndian, &val); err != nil {
			return nil, err
		}
		out.value = int64(val)
		script, err := readVarBytes(r)
		if err != nil {
			return nil, err
		}
		out.script = script
		tx.outputs = append(tx.outputs, out)
	}
	if err := binary.Read(r, binary.LittleEndian, &tx.lockTime); err != nil {
		return nil, err
	}
	return tx, nil
}

func parseScriptSig(script []byte) (sig, pub []byte, err error) {
	if len(script) < 2 {
		return nil, nil, errors.New("scriptSig too short")
	}
	sig, rest, err := readPush(script)
	if err != nil {
		return nil, nil, err
	}
	pub, rest, err = readPush(rest)
	if err != nil {
		return nil, nil, err
	}
	if len(rest) != 0 {
		return nil, nil, errors.New("scriptSig trailing bytes")
	}
	return sig, pub, nil
}

func readPush(b []byte) (push, rest []byte, err error) {
	if len(b) == 0 {
		return nil, nil, errors.New("empty push")
	}
	n := int(b[0])
	if n >= 0x4c || 1+n > len(b) {
		return nil, nil, errors.New("invalid push")
	}
	return b[1 : 1+n], b[1+n:], nil
}

func verifyDERAgainstDigest(pubCompressed, digest, der []byte) error {
	sig, err := parseDERSignature(der)
	if err != nil {
		return err
	}
	pub, err := btcec.ParsePubKey(pubCompressed)
	if err != nil {
		return err
	}
	if !sig.Verify(digest, pub) {
		return errors.New("signature does not verify")
	}
	return nil
}

func p2pkhScriptFromAddress(addr string) ([]byte, error) {
	pubHash, err := pubkeyHashFromAddress(addr)
	if err != nil {
		return nil, err
	}
	return p2pkhScript(pubHash), nil
}

func pubkeyHashFromAddress(addr string) ([]byte, error) {
	if err := ValidateAddress(addr); err != nil {
		return nil, err
	}
	_, payload, err := DecodeCashAddr(addr)
	if err != nil {
		return nil, err
	}
	if len(payload) != 21 || payload[0] != VersionP2PKH20 {
		return nil, fmt.Errorf("bch: address is not p2pkh")
	}
	return append([]byte(nil), payload[1:]...), nil
}

func p2pkhScript(pubKeyHash []byte) []byte {
	return append(append(append([]byte{0x76, 0xa9, 0x14}, pubKeyHash...), 0x88), 0xac)
}

func hash160Bytes(compressedPub []byte) []byte {
	sha := sha256.Sum256(compressedPub)
	r := ripemd160.New()
	_, _ = r.Write(sha[:])
	return r.Sum(nil)
}

func decodeTxID(txid string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(strings.TrimSpace(txid))
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("bch: txid must be 32-byte hex")
	}
	reverseInPlace(raw)
	copy(out[:], raw)
	return out, nil
}

func doubleSHA256(raw []byte) [32]byte {
	first := sha256.Sum256(raw)
	return sha256.Sum256(first[:])
}

func reverseInPlace(raw []byte) {
	for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
		raw[i], raw[j] = raw[j], raw[i]
	}
}

func writeVarBytes(b *bytes.Buffer, raw []byte) {
	writeVarInt(b, uint64(len(raw)))
	b.Write(raw)
}

func appendVarBytes(dst, raw []byte) []byte {
	var buf bytes.Buffer
	writeVarBytes(&buf, raw)
	return append(dst, buf.Bytes()...)
}

func writeVarInt(b *bytes.Buffer, value uint64) {
	switch {
	case value < 0xfd:
		b.WriteByte(byte(value))
	case value <= 0xffff:
		b.WriteByte(0xfd)
		_ = binary.Write(b, binary.LittleEndian, uint16(value))
	case value <= 0xffffffff:
		b.WriteByte(0xfe)
		_ = binary.Write(b, binary.LittleEndian, uint32(value))
	default:
		b.WriteByte(0xff)
		_ = binary.Write(b, binary.LittleEndian, value)
	}
}

func readVarInt(r *bytes.Reader) (uint64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	switch b {
	case 0xfd:
		var v uint16
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return uint64(v), nil
	case 0xfe:
		var v uint32
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return uint64(v), nil
	case 0xff:
		var v uint64
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return v, nil
	default:
		return uint64(b), nil
	}
}

func readVarBytes(r *bytes.Reader) ([]byte, error) {
	n, err := readVarInt(r)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, n)
	if _, err := r.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func compressPubKey(raw []byte) ([]byte, error) {
	switch len(raw) {
	case 33:
		if _, err := btcec.ParsePubKey(raw); err != nil {
			return nil, err
		}
		return append([]byte(nil), raw...), nil
	case 65:
		pub, err := btcec.ParsePubKey(raw)
		if err != nil {
			return nil, err
		}
		return pub.SerializeCompressed(), nil
	default:
		return nil, fmt.Errorf("bch: pubkey must be 33 or 65 bytes, got %d", len(raw))
	}
}

func decodeCompressedPubHex(hexStr string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		return nil, fmt.Errorf("bch: pubkey hex: %w", err)
	}
	return compressPubKey(raw)
}
