package protocol

import (
	"fmt"
	"strings"
)

// Opaque, case-sensitive identity strings carried on Host-client frames.
// The node implementation of the same wire tokens lives in 07.

type TenantID string
type Environment string
type WalletID string
type CallerScope string
type OperationKind string
type OperationID string
type AttemptID string
type SessionID string
type NodeID string
type PeerID string
type CoordinatorPeerID string

// Well-known operation kinds for the first protocol revision.
const (
	OpKindDKG     OperationKind = "dkg"
	OpKindSign    OperationKind = "sign"
	OpKindReshare OperationKind = "reshare"
)

// ValidateTenantID rejects empty IDs and leading/trailing whitespace.
func ValidateTenantID(id TenantID) error {
	s := string(id)
	if s == "" {
		return fmt.Errorf("tenant_id: empty")
	}
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("tenant_id: leading or trailing whitespace")
	}
	return nil
}

// ValidateNonEmpty rejects empty opaque IDs.
func ValidateNonEmpty(label, value string) error {
	if value == "" {
		return fmt.Errorf("%s: empty", label)
	}
	return nil
}
