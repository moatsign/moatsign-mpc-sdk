package mpcsdk

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Frozen error-code strings for inspect and signing-policy paths.
const (
	CodePolicyDenied       = "policy_denied"
	CodeInspectUnavailable = "inspect_unavailable"
	CodeEngineMismatch     = "engine_mismatch"
	CodeIntentConflict     = "intent_conflict"
	CodeOperationNotFound  = "operation_not_found"
)

var (
	// ErrPolicyDenied is returned when SigningPolicy rejects a submit.
	ErrPolicyDenied = errors.New(CodePolicyDenied)
	// ErrInspectUnavailable is returned when inspect is unwired, Host lacks HostInspector,
	// or fresh mode cannot probe (e.g. no Routes configured).
	ErrInspectUnavailable = errors.New(CodeInspectUnavailable)
	// ErrEngineMismatch is returned when wallet engine disagrees with request profile.
	ErrEngineMismatch = errors.New(CodeEngineMismatch)
)

// ErrorCode returns the frozen code string when err wraps a known sentinel.
func ErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrPolicyDenied):
		return CodePolicyDenied
	case errors.Is(err, ErrInspectUnavailable):
		return CodeInspectUnavailable
	case errors.Is(err, ErrEngineMismatch):
		return CodeEngineMismatch
	case errors.Is(err, ErrInvalidRequest):
		return "err_invalid_request"
	default:
		return ""
	}
}

// HostInspector is an optional Host capability for wallet/ref inspection.
// Historical InspectRefs reads registered membership; fresh probes route
// reachability (ProbeDial) without starting a signing session.
// Fresh may still return ErrInspectUnavailable when probing is impossible.
type HostInspector interface {
	InspectWallet(context.Context, InspectWalletRequest) (*WalletInspection, error)
	InspectRefs(context.Context, InspectRefsRequest) (*InspectRefsResult, error)
}

// HostPolicy is an optional Host capability. Accept must consult the
// active policy; Set/Get must not be reachable via ordinary Accept.
type HostPolicy interface {
	SetSigningPolicy(context.Context, SetSigningPolicyRequest) (*SigningPolicy, error)
	GetSigningPolicy(context.Context, GetSigningPolicyRequest) (*SigningPolicy, error)
}

// InspectWalletRequest selects one product wallet.
type InspectWalletRequest struct {
	WalletID string
	KeyRef   string // optional; defaults to WalletID
}

// WalletInspection is the public inspect view (no share / seed / xprv).
type WalletInspection struct {
	WalletID           string    `json:"wallet_id"`
	KeyRef             string    `json:"key_ref"`
	Engine             string    `json:"engine"`
	Threshold          int       `json:"threshold"`
	N                  int       `json:"n"`
	MemberFingerprints []string  `json:"member_fingerprints"`
	Epoch              uint64    `json:"epoch"`
	ChainCodeBound     bool      `json:"chain_code_bound"`
	HDModel            string    `json:"hd_model"`
	ObservedAt         time.Time `json:"observed_at"`
}

// InspectMode selects historical vs fresh observation.
type InspectMode string

const (
	InspectModeHistorical InspectMode = "historical"
	InspectModeFresh      InspectMode = "fresh"
)

// InspectRefsRequest batches keyRef observation (historical mode is always supported).
type InspectRefsRequest struct {
	KeyRefs     []string
	ExpectedAlg string
	Mode        InspectMode
}

// InspectRefItem is one keyRef observation row.
type InspectRefItem struct {
	KeyRef         string    `json:"key_ref"`
	Status         string    `json:"status"`
	AvailableNodes int       `json:"available_nodes"`
	UnknownNodes   int       `json:"unknown_nodes"`
	Threshold      int       `json:"threshold"`
	Reason         string    `json:"reason"`
	ObservedAt     time.Time `json:"observed_at"`
}

// InspectRefsResult is the batch inspect response.
type InspectRefsResult struct {
	Mode  InspectMode      `json:"mode"`
	Items []InspectRefItem `json:"items"`
}

// SigningPolicy is a versioned participation / submit policy.
type SigningPolicy struct {
	WalletID          string    `json:"wallet_id"`
	Version           uint64    `json:"version"`
	AllowedProfiles   []string  `json:"allowed_profiles,omitempty"`
	AllowedNetworks   []string  `json:"allowed_networks,omitempty"`
	MaxAmountAtomic   string    `json:"max_amount_atomic,omitempty"`
	RequireMemoOrTag  bool      `json:"require_memo_or_tag,omitempty"`
	RequiredNodeIDs   []string  `json:"required_node_ids,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// SetSigningPolicyRequest publishes a new policy version.
type SetSigningPolicyRequest struct {
	WalletID        string
	ExpectedVersion uint64 // 0 creates first version as 1; else must match current
	Policy          SigningPolicy
}

// GetSigningPolicyRequest reads the active policy.
type GetSigningPolicyRequest struct {
	WalletID string
}

// InspectWallet delegates to HostInspector when the Host implements it.
func (c *Client) InspectWallet(ctx context.Context, req InspectWalletRequest) (*WalletInspection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.requireHost(); err != nil {
		return nil, err
	}
	ins, ok := c.host.(HostInspector)
	if !ok {
		return nil, fmt.Errorf("%w: host does not implement InspectWallet", ErrInspectUnavailable)
	}
	if req.WalletID == "" && req.KeyRef == "" {
		return nil, fmt.Errorf("%w: wallet_id or key_ref required", ErrInvalidRequest)
	}
	return ins.InspectWallet(ctx, req)
}

// InspectRefs delegates to HostInspector when available.
func (c *Client) InspectRefs(ctx context.Context, req InspectRefsRequest) (*InspectRefsResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.requireHost(); err != nil {
		return nil, err
	}
	ins, ok := c.host.(HostInspector)
	if !ok {
		return nil, fmt.Errorf("%w: host does not implement InspectRefs", ErrInspectUnavailable)
	}
	if len(req.KeyRefs) == 0 {
		return nil, fmt.Errorf("%w: key_refs required", ErrInvalidRequest)
	}
	if req.Mode == "" {
		req.Mode = InspectModeHistorical
	}
	return ins.InspectRefs(ctx, req)
}

// SetSigningPolicy delegates to HostPolicy when available.
func (c *Client) SetSigningPolicy(ctx context.Context, req SetSigningPolicyRequest) (*SigningPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.requireHost(); err != nil {
		return nil, err
	}
	pol, ok := c.host.(HostPolicy)
	if !ok {
		return nil, fmt.Errorf("%w: host does not implement SetSigningPolicy", ErrInspectUnavailable)
	}
	if req.WalletID == "" {
		return nil, fmt.Errorf("%w: wallet_id required", ErrInvalidRequest)
	}
	return pol.SetSigningPolicy(ctx, req)
}

// GetSigningPolicy delegates to HostPolicy when available.
func (c *Client) GetSigningPolicy(ctx context.Context, req GetSigningPolicyRequest) (*SigningPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.requireHost(); err != nil {
		return nil, err
	}
	pol, ok := c.host.(HostPolicy)
	if !ok {
		return nil, fmt.Errorf("%w: host does not implement GetSigningPolicy", ErrInspectUnavailable)
	}
	if req.WalletID == "" {
		return nil, fmt.Errorf("%w: wallet_id required", ErrInvalidRequest)
	}
	return pol.GetSigningPolicy(ctx, req)
}
