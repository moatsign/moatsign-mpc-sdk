package mpcsdk

import "context"
import "github.com/moatsign/moatsign-mpc-sdk/protocol"

// WalletKind selects independent-account vs HD-root material.
type WalletKind string

const (
	WalletKindSingleKey WalletKind = "single_key"
	WalletKindHDRoot    WalletKind = "hd_root"
)

// Config opens a tenant-bound SDK client.
type Config struct {
	// Host is the authenticated, tenant-bound durable host of this client.
	Host Host
	// TenantID is required. All wallet, derive, and sign calls inherit it.
	TenantID protocol.TenantID

	// Environment is the deployment environment (for example "local").
	Environment protocol.Environment

	// IdentityPath is optional; when set, Open loads or creates a coordinator
	// libp2p identity for future node dialing. Unused by current stubs beyond
	// validation that the file can be created/read.
	IdentityPath string

	// ListenAddrs are optional libp2p listen multiaddrs for the coordinator.
	// When empty, Open does not start a host (orchestration stubs only).
	ListenAddrs []string
}

// Host is provided by the application. QueryOperation must be side-effect free.
type Host interface {
	Scope() (protocol.TenantID, protocol.Environment)
	CreateWallet(context.Context, CreateWalletRequest) (*WalletInfo, error)
	GetPublic(context.Context, GetPublicRequest) (*PublicKeyInfo, error)
	Accept(context.Context, SubmitSignRequest) (*OperationHandle, error)
	QueryOperation(context.Context, string) (*SignResult, error)
}

// CreateWalletRequest starts (or replays) a DKG operation.
type CreateWalletRequest struct {
	OperationID string
	WalletID    string
	Kind        WalletKind
	Profile     string
	Members     []string
	Threshold   int
}

// WalletInfo is the public result of a completed CreateWallet.
type WalletInfo struct {
	WalletID        string
	KeyRef          string
	Kind            WalletKind
	PublicKey       []byte
	ChainCode       []byte // HD only; nil for single_key
	RootFingerprint string
	Epoch           uint64
	Threshold       int
	Members         []string
	Environment     protocol.Environment
	TenantID        protocol.TenantID
}

// GetPublicRequest reads a registered key reference.
type GetPublicRequest struct {
	KeyRef  string
	Profile string
	Network string
}

// PublicKeyInfo is a publicly encoded key / address binding.
type PublicKeyInfo struct {
	KeyRef    string
	PublicKey []byte
	Address   string
	Profile   string
	Network   string
}

// DerivePublicRequest performs offline non-hardened public CKD.
// ParentPub + ChainCode are required for the stub to derive without a node.
type DerivePublicRequest struct {
	ParentKeyRef string
	ParentPub    []byte // 33-byte compressed or 65-byte uncompressed SEC1
	ChainCode    []byte // 32 bytes
	Path         string // e.g. "0/0"
	Profile      string
	Network      string
}

// DerivedPublic is the result of DerivePublic.
type DerivedPublic struct {
	ParentKeyRef string
	ChildKeyRef  string
	Path         string
	PublicKey    []byte
	Address      string
	Profile      string
	Network      string
}

// SubmitSignRequest persists acceptance of a frozen sign plan (host-side).
type SubmitSignRequest struct {
	OperationID string
	KeyRef      string
	Epoch       uint64
	Network     string
	Profile     string
	Plan        []byte // opaque frozen plan bytes for the chain adapter
	ExternalRef string
}

// OperationHandle is returned after SubmitSign accepts a request.
type OperationHandle struct {
	OperationID string
	Status      string
	TenantID    protocol.TenantID
}

// WaitRequest polls an accepted operation until terminal or deadline.
type WaitRequest struct {
	OperationID string
}

// SignResult is a verified sign outcome (or terminal failure).
type SignResult struct {
	OperationID   string
	Status        string
	SignedTx      []byte
	Fingerprint   string
	ErrorCategory string
}
