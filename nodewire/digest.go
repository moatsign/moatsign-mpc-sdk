package nodewire

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// ctrlAuthDomain is the fixed domain-separation prefix for control-frame
// digests. It is not configurable (S-Hard-CtrlAuth §3.2).
const ctrlAuthDomain = "moatsign-ctrlauth-v1"

// signRequest is the canonical sign DTO: Request field order, Ts and Nonce
// included, Sig excluded. JSON tags match Request so omitempty and nil-slice
// behavior follow encoding/json. Callers must not rewrite nil slices to empty
// before signing.
type signRequest struct {
	Action, Tenant, Environment, Wallet, Operation, Attempt, Kind, Path string
	Epoch                                                               uint64
	FromEpoch                                                           uint64 `json:",omitempty"`
	Threshold                                                           int
	Members, Signers                                                    []string
	ChainCode, Digest                                                   []byte
	DescriptionDigest                                                   []byte
	Routes                                                              map[string]string
	Algorithm, ExpectedPublicKey                                        string
	Slip10ShareIndex                                                    int    `json:",omitempty"`
	Slip10ShareData                                                     []byte `json:",omitempty"`
	Ts                                                                  int64  `json:",omitempty"`
	Nonce                                                               []byte `json:",omitempty"`
}

func signDTOFrom(req Request) signRequest {
	return signRequest{
		Action:            req.Action,
		Tenant:            req.Tenant,
		Environment:       req.Environment,
		Wallet:            req.Wallet,
		Operation:         req.Operation,
		Attempt:           req.Attempt,
		Kind:              req.Kind,
		Path:              req.Path,
		Epoch:             req.Epoch,
		FromEpoch:         req.FromEpoch,
		Threshold:         req.Threshold,
		Members:           req.Members,
		Signers:           req.Signers,
		ChainCode:         req.ChainCode,
		Digest:            req.Digest,
		DescriptionDigest: req.DescriptionDigest,
		Routes:            req.Routes,
		Algorithm:         req.Algorithm,
		ExpectedPublicKey: req.ExpectedPublicKey,
		Slip10ShareIndex:  req.Slip10ShareIndex,
		Slip10ShareData:   req.Slip10ShareData,
		Ts:                req.Ts,
		Nonce:             req.Nonce,
	}
}

// DigestForSign is the CA-1 canonical control-frame digest (S-Hard-CtrlAuth §3.2).
//
// The signed payload is JSON of a DTO with Request's field order, including Ts
// and Nonce and excluding Sig. Nil slices and maps are passed through
// unchanged. Routes are sorted by encoding/json's map key sort.
//
// Encoding is json.NewEncoder with SetEscapeHTML(false), not json.Marshal.
// json.Marshal always escapes &, <, and > as \u0026, \u003c, and \u003e.
// Encoder.Encode also appends one trailing newline; that byte is stripped so
// the hashed payload is the JSON text only (Marshal framing, Encoder escapes).
//
//	digest = SHA-256( "moatsign-ctrlauth-v1" || 0x00 || payload )
//
// 07 internal/ctrlwire and 08 nodewire each implement this function and must
// not import each other. testdata/ctrlauth/v1 is the shared golden hex; 07 is
// the fixture authority.
func DigestForSign(req Request) ([]byte, error) {
	payload, err := marshalSignPayload(signDTOFrom(req))
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(ctrlAuthDomain))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(payload)
	return h.Sum(nil), nil
}

// marshalSignPayload emits canonical JSON for the sign DTO.
// It uses Encoder.SetEscapeHTML(false) and drops the single trailing newline
// that Encoder.Encode appends.
func marshalSignPayload(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return nil, fmt.Errorf("ctrlauth: encoder payload missing trailing newline")
	}
	out := make([]byte, len(b)-1)
	copy(out, b[:len(b)-1])
	return out, nil
}
