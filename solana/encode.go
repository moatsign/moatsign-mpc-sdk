package solana

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// encodeCompactU16 writes a Solana compact-u16 length.
func encodeCompactU16(dst []byte, n int) ([]byte, error) {
	if n < 0 || n > 0xffff {
		return nil, fmt.Errorf("solana: compact-u16 out of range: %d", n)
	}
	v := uint16(n)
	switch {
	case v < 0x80:
		return append(dst, byte(v)), nil
	case v < 0x4000:
		return append(dst, byte(v&0x7f)|0x80, byte(v>>7)), nil
	default:
		return append(dst, byte(v&0x7f)|0x80, byte((v>>7)&0x7f)|0x80, byte(v>>14)), nil
	}
}

func decodeCompactU16(src []byte) (int, int, error) {
	if len(src) == 0 {
		return 0, 0, errors.New("solana: empty compact-u16")
	}
	val := uint16(src[0] & 0x7f)
	if src[0]&0x80 == 0 {
		return int(val), 1, nil
	}
	if len(src) < 2 {
		return 0, 0, errors.New("solana: truncated compact-u16")
	}
	val |= uint16(src[1]&0x7f) << 7
	if src[1]&0x80 == 0 {
		return int(val), 2, nil
	}
	if len(src) < 3 {
		return 0, 0, errors.New("solana: truncated compact-u16")
	}
	val |= uint16(src[2]&0x7f) << 14
	return int(val), 3, nil
}

// systemTransferData builds SystemProgram::Transfer instruction data.
func systemTransferData(lamports uint64) []byte {
	buf := make([]byte, 12)
	binary.LittleEndian.PutUint32(buf[0:4], 2) // Transfer
	binary.LittleEndian.PutUint64(buf[4:12], lamports)
	return buf
}

func parseSystemTransferLamports(data []byte) (uint64, error) {
	if len(data) != 12 {
		return 0, fmt.Errorf("solana: transfer data len %d, want 12", len(data))
	}
	if binary.LittleEndian.Uint32(data[0:4]) != 2 {
		return 0, errors.New("solana: not a SystemProgram Transfer")
	}
	return binary.LittleEndian.Uint64(data[4:12]), nil
}
