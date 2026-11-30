package kaspa

import (
	"encoding/binary"
)

func writeLen(h *keyedBlake2b, n int) {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(n))
	h.write(buf[:])
}

func writeU8(h *keyedBlake2b, v byte) { h.write([]byte{v}) }

func writeU16(h *keyedBlake2b, v uint16) {
	var buf [2]byte
	binary.LittleEndian.PutUint16(buf[:], v)
	h.write(buf[:])
}

func writeU32(h *keyedBlake2b, v uint32) {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], v)
	h.write(buf[:])
}

func writeU64(h *keyedBlake2b, v uint64) {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], v)
	h.write(buf[:])
}

func writeVarBytes(h *keyedBlake2b, b []byte) {
	writeLen(h, len(b))
	if len(b) > 0 {
		h.write(b)
	}
}

func writeBool(h *keyedBlake2b, v bool) {
	if v {
		writeU8(h, 1)
	} else {
		writeU8(h, 0)
	}
}
