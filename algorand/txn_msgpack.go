package algorand

import (
	"encoding/base64"
	"fmt"
)

// encodePaymentTxnMsgpack emits canonical unsigned Payment MessagePack.
func encodePaymentTxnMsgpack(plan TransferPlan) ([]byte, error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, err
	}
	snd, err := DecodeAddress(plan.Sender)
	if err != nil {
		return nil, err
	}
	rcv, err := DecodeAddress(plan.Receiver)
	if err != nil {
		return nil, err
	}
	gh, err := base64.StdEncoding.DecodeString(plan.GenesisHashB64)
	if err != nil || len(gh) != 32 {
		return nil, fmt.Errorf("algorand: genesis hash must be 32 bytes")
	}
	amt, err := parsePositiveDecimal("amountMicro", plan.AmountMicro)
	if err != nil {
		return nil, err
	}
	fee, err := parsePositiveDecimal("feeMicro", plan.FeeMicro)
	if err != nil {
		return nil, err
	}
	fv, err := parseNonNegDecimal("firstValid", plan.FirstValid)
	if err != nil {
		return nil, err
	}
	lv, err := parsePositiveDecimal("lastValid", plan.LastValid)
	if err != nil {
		return nil, err
	}
	note, err := noteBytes(plan)
	if err != nil {
		return nil, err
	}

	type kv struct {
		k string
		v []byte
	}
	// Algorand omits empty optional fields from canonical MessagePack. Including
	// note as bin(0) makes algod re-encode without it and reject the signature.
	fields := []kv{
		{k: "amt", v: mpUint(amt)},
		{k: "fee", v: mpUint(fee)},
		{k: "fv", v: mpUint(fv)},
		{k: "gen", v: mpString(plan.GenesisID)},
		{k: "gh", v: mpBin(gh)},
		{k: "lv", v: mpUint(lv)},
	}
	if len(note) > 0 {
		fields = append(fields, kv{k: "note", v: mpBin(note)})
	}
	fields = append(fields,
		kv{k: "rcv", v: mpBin(rcv)},
		kv{k: "snd", v: mpBin(snd)},
		kv{k: "type", v: mpString("pay")},
	)

	out := mpMapHeader(len(fields))
	for _, f := range fields {
		out = append(out, mpString(f.k)...)
		out = append(out, f.v...)
	}
	return out, nil
}

func encodeSignedPaymentMsgpack(sig, txn []byte) []byte {
	out := mpMapHeader(2)
	out = append(out, mpString("sig")...)
	out = append(out, mpBin(sig)...)
	out = append(out, mpString("txn")...)
	out = append(out, txn...)
	return out
}

// parseSignedPaymentMsgpack extracts sig and txn from our canonical signed wrapper.
func parseSignedPaymentMsgpack(raw []byte) (sig, txn []byte, err error) {
	if len(raw) < 8 {
		return nil, nil, fmt.Errorf("algorand: signed msgpack too short")
	}
	if raw[0] != 0x82 {
		return nil, nil, fmt.Errorf("algorand: signed map header mismatch")
	}
	off := 1
	key, off, err := readMPString(raw, off)
	if err != nil || key != "sig" {
		return nil, nil, fmt.Errorf("algorand: missing sig field")
	}
	sig, off, err = readMPBin(raw, off)
	if err != nil {
		return nil, nil, err
	}
	key, off, err = readMPString(raw, off)
	if err != nil || key != "txn" {
		return nil, nil, fmt.Errorf("algorand: missing txn field")
	}
	if off >= len(raw) {
		return nil, nil, fmt.Errorf("algorand: empty txn")
	}
	return sig, raw[off:], nil
}

func readMPString(b []byte, off int) (string, int, error) {
	if off >= len(b) {
		return "", off, fmt.Errorf("algorand: truncated string")
	}
	tag := b[off]
	off++
	var n int
	switch {
	case tag >= 0xa0 && tag <= 0xbf:
		n = int(tag & 0x1f)
	case tag == 0xd9:
		if off >= len(b) {
			return "", off, fmt.Errorf("algorand: truncated str8")
		}
		n = int(b[off])
		off++
	case tag == 0xda:
		if off+1 >= len(b) {
			return "", off, fmt.Errorf("algorand: truncated str16")
		}
		n = int(b[off])<<8 | int(b[off+1])
		off += 2
	default:
		return "", off, fmt.Errorf("algorand: unexpected string tag %x", tag)
	}
	if off+n > len(b) {
		return "", off, fmt.Errorf("algorand: string past end")
	}
	return string(b[off : off+n]), off + n, nil
}

func readMPBin(b []byte, off int) ([]byte, int, error) {
	if off >= len(b) {
		return nil, off, fmt.Errorf("algorand: truncated bin")
	}
	tag := b[off]
	off++
	var n int
	switch tag {
	case 0xc4:
		if off >= len(b) {
			return nil, off, fmt.Errorf("algorand: truncated bin8")
		}
		n = int(b[off])
		off++
	case 0xc5:
		if off+1 >= len(b) {
			return nil, off, fmt.Errorf("algorand: truncated bin16")
		}
		n = int(b[off])<<8 | int(b[off+1])
		off += 2
	default:
		return nil, off, fmt.Errorf("algorand: unexpected bin tag %x", tag)
	}
	if off+n > len(b) {
		return nil, off, fmt.Errorf("algorand: bin past end")
	}
	out := append([]byte(nil), b[off:off+n]...)
	return out, off + n, nil
}

func mpMapHeader(n int) []byte {
	if n < 16 {
		return []byte{0x80 | byte(n)}
	}
	if n < 65536 {
		return []byte{0xde, byte(n >> 8), byte(n)}
	}
	panic("algorand msgpack: map too large")
}

func mpString(s string) []byte {
	b := []byte(s)
	n := len(b)
	var hdr []byte
	switch {
	case n < 32:
		hdr = []byte{0xa0 | byte(n)}
	case n < 256:
		hdr = []byte{0xd9, byte(n)}
	case n < 65536:
		hdr = []byte{0xda, byte(n >> 8), byte(n)}
	default:
		panic("algorand msgpack: string too large")
	}
	return append(hdr, b...)
}

func mpBin(b []byte) []byte {
	n := len(b)
	var hdr []byte
	switch {
	case n < 256:
		hdr = []byte{0xc4, byte(n)}
	case n < 65536:
		hdr = []byte{0xc5, byte(n >> 8), byte(n)}
	default:
		panic("algorand msgpack: bin too large")
	}
	return append(hdr, b...)
}

func mpUint(n uint64) []byte {
	switch {
	case n <= 0x7f:
		return []byte{byte(n)}
	case n <= 0xff:
		return []byte{0xcc, byte(n)}
	case n <= 0xffff:
		return []byte{0xcd, byte(n >> 8), byte(n)}
	case n <= 0xffffffff:
		return []byte{0xce, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		return []byte{
			0xcf,
			byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32),
			byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n),
		}
	}
}