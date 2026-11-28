package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// ProtocolVersion is the control-frame schema revision carried in JSON bodies.
const ProtocolVersion uint32 = 1

// MaxFramePayload is the maximum accepted length-prefixed control payload.
const MaxFramePayload = 1 << 20 // 1 MiB

// FrameType identifies a control message.
type FrameType string

const (
	FramePrepare      FrameType = "prepare"
	FrameStart        FrameType = "start"
	FrameCancel       FrameType = "cancel"
	FrameResult       FrameType = "result"
	FrameRound        FrameType = "round"
	FrameBroadcastAck FrameType = "broadcast_ack"
)

// Header is the common envelope for versioned control messages.
type Header struct {
	Version  uint32    `json:"version"`
	Type     FrameType `json:"type"`
	TenantID TenantID  `json:"tenant_id"`
}

// PrepareFrame asks a node to register a prepared attempt.
type PrepareFrame struct {
	Header
	Environment       Environment       `json:"environment"`
	WalletID          WalletID          `json:"wallet_id"`
	CallerScope       CallerScope       `json:"caller_scope"`
	OperationKind     OperationKind     `json:"operation_kind"`
	OperationID       OperationID       `json:"operation_id"`
	AttemptID         AttemptID         `json:"attempt_id"`
	SessionID         SessionID         `json:"session_id"`
	Epoch             uint64            `json:"epoch"`
	CoordinatorPeerID CoordinatorPeerID `json:"coordinator_peer_id"`
	Members           []NodeID          `json:"members"`
	Path              string            `json:"path,omitempty"`
	PlanDigestHex     string            `json:"plan_digest_hex,omitempty"`
	InputID           string            `json:"input_id,omitempty"`
	AuthorizationUntil int64            `json:"authorization_until_ms,omitempty"`
	BindingDigestHex  string            `json:"binding_digest_hex"`
}

// StartFrame authorizes a prepared attempt to create a protocol instance.
type StartFrame struct {
	Header
	Environment      Environment `json:"environment"`
	AttemptID        AttemptID   `json:"attempt_id"`
	SessionID        SessionID   `json:"session_id"`
	BindingDigestHex string      `json:"binding_digest_hex"`
}

// CancelFrame requests stop of an attempt (may arrive before Prepare).
type CancelFrame struct {
	Header
	Environment      Environment `json:"environment"`
	AttemptID        AttemptID   `json:"attempt_id"`
	SessionID        SessionID   `json:"session_id"`
	BindingDigestHex string      `json:"binding_digest_hex"`
	Reason           string      `json:"reason,omitempty"`
}

// ResultFrame carries a public attempt outcome.
type ResultFrame struct {
	Header
	Environment      Environment `json:"environment"`
	AttemptID        AttemptID   `json:"attempt_id"`
	SessionID        SessionID   `json:"session_id"`
	NodeID           NodeID      `json:"node_id"`
	Status           string      `json:"status"`
	ErrorCategory    string      `json:"error_category,omitempty"`
	SignatureHex     string      `json:"signature_hex,omitempty"`
	BindingDigestHex string      `json:"binding_digest_hex"`
}

// RoundFrame forwards an opaque engine round payload between members.
type RoundFrame struct {
	Header
	Environment Environment `json:"environment"`
	SessionID   SessionID   `json:"session_id"`
	AttemptID   AttemptID   `json:"attempt_id"`
	FromNodeID  NodeID      `json:"from_node_id"`
	ToNodeID    NodeID      `json:"to_node_id,omitempty"` // empty => broadcast
	Round       uint32      `json:"round"`
	MessageType string      `json:"message_type"`
	Slot        uint32      `json:"slot"`
	PayloadHex  string      `json:"payload_hex"`
}

// BroadcastAckFrame confirms observation of one broadcast slot payload digest.
type BroadcastAckFrame struct {
	Header
	Environment     Environment `json:"environment"`
	SessionID       SessionID   `json:"session_id"`
	AttemptID       AttemptID   `json:"attempt_id"`
	FromNodeID      NodeID      `json:"from_node_id"`
	Round           uint32      `json:"round"`
	MessageType     string      `json:"message_type"`
	Slot            uint32      `json:"slot"`
	PayloadDigestHex string     `json:"payload_digest_hex"`
}

// WriteFrame marshals v as JSON and writes a uint32 big-endian length prefix.
func WriteFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(payload) > MaxFramePayload {
		return fmt.Errorf("frame payload %d exceeds max %d", len(payload), MaxFramePayload)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

// ReadFrame reads one length-prefixed JSON control frame into v.
func ReadFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFramePayload {
		return fmt.Errorf("invalid frame length %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}

// PeekFrameType reads the length-prefixed payload and returns its type field
// without consuming a typed decode. The raw JSON bytes are also returned.
func PeekFrameType(r io.Reader) (FrameType, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFramePayload {
		return "", nil, fmt.Errorf("invalid frame length %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", nil, err
	}
	var probe struct {
		Type FrameType `json:"type"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil {
		return "", nil, err
	}
	return probe.Type, payload, nil
}
