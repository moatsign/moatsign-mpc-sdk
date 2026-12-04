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

	// IdentityPath is optional; when set, callers may load or create a
	// coordinator libp2p identity for node dialing (Host implementations).
	IdentityPath string

	// ListenAddrs are optional libp2p listen multiaddrs for the coordinator.
	// When empty, the SDK client itself does not start a libp2p host; the
	// application-supplied Host owns networking.
	ListenAddrs []string
}

// Host is provided by the application. QueryOperation must be side-effect free.
// Optional Host capabilities: HostInspector + HostPolicy (see inspect_policy.go).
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

// Slip10RootShare is one threshold share of a 64-byte SLIP-0010 root.
type Slip10RootShare struct {
	Index int
	Data  []byte
}

// DerivePublicRequest performs offline derive.
// ECDSA: ParentPub + ChainCode + non-hardened path (e.g. "0/0").
// FROST slip10 chains (solana/sui/aptos/movement/near): Slip10RootShares +
// Slip10Threshold + hardened path m/44'/…' — lab / reconstruct-then-local only
// (production Host frost+hd_root Create/Derive closed; see Slip10RootShares).
// Cardano Icarus: ParentPub(32)+ChainCode(32)=account XPub; Path =
// m/1852'/1815'/{account}'/{role}/{index}; WalletID optional (=ParentKeyRef).
type DerivePublicRequest struct {
	ParentKeyRef string
	ParentPub    []byte // ECDSA SEC1, or Cardano 32-byte account payment pub
	ChainCode    []byte // 32 bytes
	Path         string // e.g. "0/0" or "m/44'/501'/0'/0'/0'" or CIP-1852
	Profile      string
	Network      string

	// WalletID is the product wallet handle (Cardano); defaults to ParentKeyRef.
	WalletID string
	// CardanoAccount binds the hardened account index in Path (label for Path A).
	// If Path's account' differs, DerivePublic fails (no silent remap).
	CardanoAccount *uint32

	// Threshold shares of a SLIP-0010 root for lab / reconstruct-then-local only.
	// Creation briefly holds the full seed in the coordinator; production Host
	// frost+hd_root Create/Derive is closed (use local_deposit for five-chain deposit).
	Slip10RootShares      []Slip10RootShare
	Slip10Threshold       int
	Slip10DeriveSessionID string // optional; defaults generated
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
