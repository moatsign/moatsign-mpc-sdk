package protocol

// AttemptKind distinguishes DKG vs sign attempts on the shared control plane.
// String values are stable wire/storage tokens; do not rename lightly.
type AttemptKind string

const (
	AttemptDKG  AttemptKind = "dkg"
	AttemptSign AttemptKind = "sign"
)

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
