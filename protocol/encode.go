package protocol

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// EncodingVersion is the canonical binding / set digest encoding revision.
const EncodingVersion uint32 = 1

// Encoder builds length-prefixed canonical bytes for SHA-256 digests.
type Encoder struct {
	buf []byte
}

// NewEncoder returns an empty encoder.
func NewEncoder() *Encoder {
	return &Encoder{buf: make([]byte, 0, 128)}
}

// Bytes returns the accumulated canonical encoding.
func (e *Encoder) Bytes() []byte {
	return append([]byte(nil), e.buf...)
}

// Uint32 appends a big-endian uint32.
func (e *Encoder) Uint32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

// Uint64 appends a big-endian uint64.
func (e *Encoder) Uint64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

// String appends a length-prefixed UTF-8 string (uint32 BE length + bytes).
func (e *Encoder) String(s string) {
	e.BytesField([]byte(s))
}

// BytesField appends a length-prefixed opaque byte string.
func (e *Encoder) BytesField(b []byte) {
	if len(b) > int(^uint32(0)) {
		panic("protocol: field too large")
	}
	e.Uint32(uint32(len(b)))
	e.buf = append(e.buf, b...)
}

// StringSet appends a sorted, de-duplicated set of strings as
// count (uint32) followed by length-prefixed items in lexicographic order.
func (e *Encoder) StringSet(items []string) error {
	uniq := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, s := range items {
		if s == "" {
			return fmt.Errorf("string set: empty element")
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		uniq = append(uniq, s)
	}
	sort.Strings(uniq)
	e.Uint32(uint32(len(uniq)))
	for _, s := range uniq {
		e.String(s)
	}
	return nil
}
