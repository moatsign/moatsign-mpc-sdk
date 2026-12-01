package native

import "github.com/moatsign/moatsign-mpc-sdk/protocol"

// PrepareRequest registers a prepared attempt on the in-process node lifecycle.
type PrepareRequest struct {
	TenantID          protocol.TenantID
	Environment       protocol.Environment
	AttemptID         protocol.AttemptID
	CallerScope       protocol.CallerScope
	OperationKind     protocol.OperationKind
	OperationID       protocol.OperationID
	CoordinatorPeerID protocol.CoordinatorPeerID
	WalletID          protocol.WalletID
	Epoch             uint64
	NodeID            protocol.NodeID
	SessionID         protocol.SessionID
	Kind              protocol.AttemptKind
	InputID           string
	BindingDigest     []byte
	DeadlineUnixMilli int64
	// FreezeDocument is the canonical session freeze (description, members,
	// attempt binding). When set, it is committed in the same transaction as
	// the prepared attempt. Empty leaves in-process tests unchanged.
	FreezeDocument []byte
}

// StartRequest advances prepared → started and may create an engine instance.
type StartRequest struct {
	TenantID          protocol.TenantID
	Environment       protocol.Environment
	AttemptID         protocol.AttemptID
	CoordinatorPeerID protocol.CoordinatorPeerID
	WalletID          protocol.WalletID
	SessionID         protocol.SessionID
	BindingDigest     []byte
}

// CancelRequest stops an attempt (may arrive before Prepare).
type CancelRequest struct {
	TenantID          protocol.TenantID
	Environment       protocol.Environment
	AttemptID         protocol.AttemptID
	CoordinatorPeerID protocol.CoordinatorPeerID
	WalletID          protocol.WalletID
	SessionID         protocol.SessionID
	Reason            string
}

// DiscardRequest seals a DKG attempt that the host has decided to abandon.
// It may arrive before a local share exists.
type DiscardRequest struct {
	TenantID          protocol.TenantID
	Environment       protocol.Environment
	AttemptID         protocol.AttemptID
	CoordinatorPeerID protocol.CoordinatorPeerID
	WalletID          protocol.WalletID
	SessionID         protocol.SessionID
	Kind              protocol.AttemptKind
	Reason            string
}

// QueryRequest reads attempt state / public result.
type QueryRequest struct {
	TenantID          protocol.TenantID
	Environment       protocol.Environment
	AttemptID         protocol.AttemptID
	CoordinatorPeerID protocol.CoordinatorPeerID
	WalletID          protocol.WalletID
}

// QueryResponse is the public view of an attempt.
type QueryResponse struct {
	State        protocol.AttemptState
	SessionID    protocol.SessionID
	Kind         protocol.AttemptKind
	PublicResult []byte
	Reason       string
	Reconciling  bool
}
