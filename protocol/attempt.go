package protocol

import (
	"fmt"
	"strings"
)

// AttemptKind distinguishes DKG vs sign attempts on the shared control plane.
// String values are stable wire/storage tokens; do not rename lightly.
type AttemptKind string

const (
	AttemptDKG  AttemptKind = "dkg"
	AttemptSign AttemptKind = "sign"
)

// ParseAttemptKind accepts wire tokens "dkg" / "sign" (case-insensitive).
func ParseAttemptKind(raw string) (AttemptKind, error) {
	switch AttemptKind(strings.ToLower(strings.TrimSpace(raw))) {
	case AttemptDKG:
		return AttemptDKG, nil
	case AttemptSign:
		return AttemptSign, nil
	default:
		return "", fmt.Errorf("attempt kind must be dkg or sign")
	}
}

// AttemptState is the persisted attempt lifecycle shared by node and Hosts.
type AttemptState string

const (
	StatePrepared  AttemptState = "prepared"
	StateStarted   AttemptState = "started"
	StateSucceeded AttemptState = "succeeded"
	StateStopped   AttemptState = "stopped"
	StateCancelled AttemptState = "cancelled"
	StateDiscarded AttemptState = "discarded"
)
