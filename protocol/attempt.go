package protocol

import (
	"fmt"
	"strings"
)

// AttemptKind distinguishes DKG vs sign vs reshare attempts on the Host-client control plane.
// String values are stable wire tokens aligned with 07 docs/wire; do not rename lightly.
type AttemptKind string

const (
	AttemptDKG     AttemptKind = "dkg"
	AttemptSign    AttemptKind = "sign"
	AttemptReshare AttemptKind = "reshare"
)

// ParseAttemptKind accepts wire tokens "dkg" / "sign" / "reshare" (case-insensitive).
func ParseAttemptKind(raw string) (AttemptKind, error) {
	switch AttemptKind(strings.ToLower(strings.TrimSpace(raw))) {
	case AttemptDKG:
		return AttemptDKG, nil
	case AttemptSign:
		return AttemptSign, nil
	case AttemptReshare:
		return AttemptReshare, nil
	default:
		return "", fmt.Errorf("attempt kind must be dkg, sign, or reshare")
	}
}

// AttemptState tokens are the Host client's view of attempt lifecycle.
// The node persists attempts in the 07 repository; these strings are wire tokens.
type AttemptState string

const (
	StatePrepared  AttemptState = "prepared"
	StateStarted   AttemptState = "started"
	StateSucceeded AttemptState = "succeeded"
	StateStopped   AttemptState = "stopped"
	StateCancelled AttemptState = "cancelled"
	StateDiscarded AttemptState = "discarded"
)
