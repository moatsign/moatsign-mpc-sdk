package p2p

import (
	"io"

	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

// SendFrame marshals v as a length-prefixed JSON control frame onto w.
func SendFrame(w io.Writer, v any) error {
	return protocol.WriteFrame(w, v)
}

// RecvFrame reads one length-prefixed JSON control frame from r into v.
func RecvFrame(r io.Reader, v any) error {
	return protocol.ReadFrame(r, v)
}
