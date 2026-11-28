package mpcsdk

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/internal/hd"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

// CreateWallet starts DKG across members. Replays use the existing host operation.
func (c *Client) CreateWallet(ctx context.Context, req CreateWalletRequest) (*WalletInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateCreateWallet(req); err != nil {
		return nil, err
	}
	if err := c.requireHost(); err != nil {
		return nil, err
	}
	return c.host.CreateWallet(ctx, req)
}

// GetPublic reads a registered public key.
func (c *Client) GetPublic(ctx context.Context, req GetPublicRequest) (*PublicKeyInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.KeyRef == "" {
		return nil, fmt.Errorf("%w: key_ref required", ErrInvalidRequest)
	}
	if err := c.requireHost(); err != nil {
		return nil, err
	}
	return c.host.GetPublic(ctx, req)
}

// DerivePublic performs offline non-hardened secp256k1 public CKD via internal/hd
// when ParentPub and ChainCode are provided, then encodes the child address with
// the chainplan adapter for Profile and Network. FROST (Ed25519) profiles return
// ErrNotDerivable. Looking up a parent keyRef from host storage is not implemented.
func (c *Client) DerivePublic(ctx context.Context, req DerivePublicRequest) (*DerivedPublic, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(req.ParentPub) == 0 || len(req.ChainCode) == 0 {
		return nil, fmt.Errorf("%w: parent_pub and chain_code required for offline derive (keyRef lookup not implemented)", ErrNotImplemented)
	}
	if req.Path == "" {
		return nil, fmt.Errorf("%w: path required", ErrInvalidRequest)
	}
	child, err := hd.DerivePublic(req.ParentPub, req.ChainCode, req.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	profile := req.Profile
	if profile == "" {
		profile = "evm"
	}
	adapter, err := chainplan.Lookup(profile)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if adapter.Algorithm() != chainplan.AlgorithmECDSA {
		return nil, fmt.Errorf("%w: profile %q (%s/%s) does not support offline BIP32 public derive", ErrNotDerivable, adapter.Name(), adapter.Algorithm(), adapter.Scheme())
	}
	addr, err := adapter.Address(child.Uncompressed, req.Network)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	childRef := req.ParentKeyRef
	if childRef != "" {
		childRef = childRef + "/" + child.Path
	} else {
		childRef = "derived/" + child.Path
	}
	return &DerivedPublic{
		ParentKeyRef: req.ParentKeyRef,
		ChildKeyRef:  childRef,
		Path:         child.Path,
		PublicKey:    append([]byte(nil), child.Uncompressed...),
		Address:      addr,
		Profile:      adapter.Name(),
		Network:      req.Network,
	}, nil
}

func validateCreateWallet(req CreateWalletRequest) error {
	if req.OperationID == "" {
		return fmt.Errorf("%w: operation_id required", ErrInvalidRequest)
	}
	if req.WalletID == "" {
		return fmt.Errorf("%w: wallet_id required", ErrInvalidRequest)
	}
	switch req.Kind {
	case WalletKindSingleKey, WalletKindHDRoot:
	default:
		return fmt.Errorf("%w: kind must be %q or %q", ErrInvalidRequest, WalletKindSingleKey, WalletKindHDRoot)
	}
	if req.Threshold < 2 {
		return fmt.Errorf("%w: threshold must be >= 2", ErrInvalidRequest)
	}
	if len(req.Members) < req.Threshold {
		return fmt.Errorf("%w: members shorter than threshold", ErrInvalidRequest)
	}
	seen := map[string]bool{}
	for _, m := range req.Members {
		if seen[m] {
			return fmt.Errorf("%w: duplicate member", ErrInvalidRequest)
		}
		seen[m] = true
		if err := protocol.ValidateNonEmpty("member", m); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidRequest, err)
		}
	}
	return nil
}

// FingerprintHex returns a short hex fingerprint of uncompressed SEC1 pubkey bytes.
func FingerprintHex(pub []byte) string {
	if len(pub) < 8 {
		return hex.EncodeToString(pub)
	}
	return hex.EncodeToString(pub[:8])
}
