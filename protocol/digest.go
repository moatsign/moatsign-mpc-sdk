package protocol

import (
	"crypto/sha256"
	"fmt"
)

// Digest is a SHA-256 binding digest.
type Digest [sha256.Size]byte

// Hex returns the lowercase hex encoding of the digest.
func (d Digest) Hex() string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(d)*2)
	for i, b := range d {
		out[i*2] = hexdigits[b>>4]
		out[i*2+1] = hexdigits[b&0x0f]
	}
	return string(out)
}

// SHA256Digest returns SHA-256 of the canonical bytes.
func SHA256Digest(canonical []byte) Digest {
	return sha256.Sum256(canonical)
}

// MemberDigestBinding is the versioned input for a sorted member-set digest.
type MemberDigestBinding struct {
	Members []NodeID
}

// CanonicalBytes encodes EncodingVersion then the sorted member set.
func (b MemberDigestBinding) CanonicalBytes() ([]byte, error) {
	e := NewEncoder()
	e.Uint32(EncodingVersion)
	items := make([]string, len(b.Members))
	for i, m := range b.Members {
		items[i] = string(m)
	}
	if err := e.StringSet(items); err != nil {
		return nil, err
	}
	return e.Bytes(), nil
}

// Digest returns SHA-256 of the member binding.
func (b MemberDigestBinding) Digest() (Digest, error) {
	raw, err := b.CanonicalBytes()
	if err != nil {
		return Digest{}, err
	}
	return SHA256Digest(raw), nil
}

// PrepareBinding is the immutable Prepare attempt binding on the Host client.
// The node implementation of the same canonical bytes lives in 07.
// Field order in CanonicalBytes is fixed and must not change within EncodingVersion.
type PrepareBinding struct {
	TenantID           TenantID
	Environment        Environment
	WalletID           WalletID
	CallerScope        CallerScope
	OperationKind      OperationKind
	OperationID        OperationID
	AttemptID          AttemptID
	SessionID          SessionID
	Epoch              uint64
	CoordinatorPeerID  CoordinatorPeerID
	Members            []NodeID
	Path               string // empty for DKG; EVM deposit path for sign
	PlanDigest         []byte // 32-byte plan digest for sign; empty for DKG
	InputID            string // empty for DKG / single-input defaults
	AuthorizationUntil int64  // unix ms; 0 if unset
}

// Validate performs basic structural checks before encoding.
func (b PrepareBinding) Validate() error {
	wk := WalletKey{TenantID: b.TenantID, Environment: b.Environment, WalletID: b.WalletID}
	if err := wk.Validate(); err != nil {
		return err
	}
	ok := OperationKey{
		TenantID:      b.TenantID,
		Environment:   b.Environment,
		CallerScope:   b.CallerScope,
		OperationKind: b.OperationKind,
		OperationID:   b.OperationID,
	}
	if err := ok.Validate(); err != nil {
		return err
	}
	if err := ValidateNonEmpty("attempt_id", string(b.AttemptID)); err != nil {
		return err
	}
	if err := ValidateNonEmpty("session_id", string(b.SessionID)); err != nil {
		return err
	}
	if err := ValidateNonEmpty("coordinator_peer_id", string(b.CoordinatorPeerID)); err != nil {
		return err
	}
	if len(b.Members) == 0 {
		return fmt.Errorf("members: empty")
	}
	if b.Path != "" {
		if _, err := NormalizeEVMDepositPath(b.Path); err != nil {
			return err
		}
	}
	if len(b.PlanDigest) != 0 && len(b.PlanDigest) != sha256.Size {
		return fmt.Errorf("plan_digest: want %d bytes", sha256.Size)
	}
	return nil
}

// CanonicalBytes encodes the Prepare binding in fixed field order.
func (b PrepareBinding) CanonicalBytes() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	path := b.Path
	if path != "" {
		norm, err := NormalizeEVMDepositPath(path)
		if err != nil {
			return nil, err
		}
		path = norm
	}
	e := NewEncoder()
	e.Uint32(EncodingVersion)
	e.String(string(b.TenantID))
	e.String(string(b.Environment))
	e.String(string(b.WalletID))
	e.String(string(b.CallerScope))
	e.String(string(b.OperationKind))
	e.String(string(b.OperationID))
	e.String(string(b.AttemptID))
	e.String(string(b.SessionID))
	e.Uint64(b.Epoch)
	e.String(string(b.CoordinatorPeerID))
	items := make([]string, len(b.Members))
	for i, m := range b.Members {
		items[i] = string(m)
	}
	if err := e.StringSet(items); err != nil {
		return nil, err
	}
	e.String(path)
	e.BytesField(b.PlanDigest)
	e.String(b.InputID)
	e.Uint64(uint64(b.AuthorizationUntil))
	return e.Bytes(), nil
}

// Digest returns SHA-256 of the Prepare binding canonical bytes.
func (b PrepareBinding) Digest() (Digest, error) {
	raw, err := b.CanonicalBytes()
	if err != nil {
		return Digest{}, err
	}
	return SHA256Digest(raw), nil
}
