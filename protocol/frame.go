package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// ProtocolVersion is the Frame schema revision carried in JSON bodies.
const ProtocolVersion uint32 = 1

// MaxFramePayload is the maximum accepted length-prefixed control payload.
const MaxFramePayload = 1 << 20 // 1 MiB

// FrameType identifies a smoke/control message on p2p.ProtocolID (/moatsign/mpc/1.0.0).
// These frames are NOT the production Host↔node control plane (nodewire Host
// client on /moatsign/attempt/1). In-process lifecycle DTOs live in the 07 node
// repository, not in this module. Authoritative contract: 07 docs/wire.
type FrameType string

const (
	FramePrepare      FrameType = "prepare"
	FrameStart        FrameType = "start"
	FrameCancel       FrameType = "cancel"
	FrameResult       FrameType = "result"
	FrameRound        FrameType = "round"
	FrameBroadcastAck FrameType = "broadcast_ack"
)

// Header is the common envelope for versioned *Frame messages.
type Header struct {
	Version  uint32    `json:"version"`
	Type     FrameType `json:"type"`
	TenantID TenantID  `json:"tenant_id"`
}

// PrepareFrame is the /moatsign/mpc/1.0.0 smoke prepare schema (hex digests, no
// FreezeDocument). Production prepare is nodewire.Request on the Host client,
// aligned with 07 docs/wire. The node implementation is in 07.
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

// StartFrame is the /moatsign/mpc/1.0.0 smoke start schema (not the nodewire
// Host-client start on /moatsign/attempt/1).
type StartFrame struct {
	Header
	Environment      Environment `json:"environment"`
	AttemptID        AttemptID   `json:"attempt_id"`
	SessionID        SessionID   `json:"session_id"`
	BindingDigestHex string      `json:"binding_digest_hex"`
}

// CancelFrame is the /moatsign/mpc/1.0.0 smoke cancel schema. The in-process
// cancel DTO lives in the 07 node repository, not in this module.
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

// RoundFrame is the /moatsign/mpc/1.0.0 smoke round schema.
// Production member rounds (nodeproc.RoundEnvelope on /moatsign/round/1) are
// implemented in the 07 node repository.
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
