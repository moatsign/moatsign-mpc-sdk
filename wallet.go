package mpcsdk

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/islishude/bip32/v2/bip32ed25519"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/internal/hd"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
	"github.com/moatsign/moatsign-mpc-sdk/slip10mpc"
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

// slip10FrostProfiles are path-HD Ed25519 chains (DerivePublic must succeed).
var slip10FrostProfiles = map[string]struct{}{
	"solana": {}, "sui": {}, "aptos": {}, "movement": {}, "near": {},
}

// DerivePublic performs offline derive then encodes the child address.
//
// secp256k1 ECDSA: non-hardened BIP32 public CKD (ParentPub+ChainCode).
// FROST slip10 five chains: threshold SLIP-0010 DeriveSession from
// Slip10RootShares (engine A); never accepts a naked full root from Host.
// Cardano Icarus: account XPub soft Derive(role).Derive(index) only —
// never long-lived full XPrv assembly for address derivation.
// Other FROST profiles (ton/stellar/algorand/hedera) remain ErrNotDerivable.
func (c *Client) DerivePublic(ctx context.Context, req DerivePublicRequest) (*DerivedPublic, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Path == "" {
		return nil, fmt.Errorf("%w: path required", ErrInvalidRequest)
	}
	profile := req.Profile
	if profile == "" {
		profile = "evm"
	}
	adapter, err := chainplan.Lookup(profile)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}

	// Cardano before slip10 / ECDSA — must not fall through to ErrNotDerivable silently.
	if adapter.Name() == "cardano" || adapter.Algorithm() == chainplan.AlgorithmCardanoIcarus {
		return c.derivePublicCardano(req, adapter)
	}

	if _, ok := slip10FrostProfiles[adapter.Name()]; ok {
		return c.derivePublicSlip10(req, adapter)
	}

	if len(req.ParentPub) == 0 || len(req.ChainCode) == 0 {
		return nil, fmt.Errorf("%w: parent_pub and chain_code required for offline derive (keyRef lookup not implemented)", ErrNotImplemented)
	}
	child, err := hd.DerivePublic(req.ParentPub, req.ChainCode, req.Path)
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

func (c *Client) derivePublicCardano(req DerivePublicRequest, adapter chainplan.Adapter) (*DerivedPublic, error) {
	if len(req.ParentPub) != 32 || len(req.ChainCode) != 32 {
		return nil, fmt.Errorf("%w: cardano requires 32-byte account pub + 32-byte chain code (account XPub; no full XPrv)", ErrInvalidRequest)
	}
	account, role, index, err := icarus.ParseAbsolutePaymentPath(req.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if req.CardanoAccount != nil && *req.CardanoAccount != account {
		return nil, fmt.Errorf("%w: path account %d does not match wallet-bound account %d", ErrInvalidRequest, account, *req.CardanoAccount)
	}
	xpubRaw := append(append([]byte(nil), req.ParentPub...), req.ChainCode...)
	xpub, err := bip32ed25519.NewXPubFromBytes(xpubRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: account xpub: %v", ErrInvalidRequest, err)
	}
	// Soft derive only — never MasterFromXPrv / long-lived XPrv for address out.
	child, err := icarus.SoftDerivePaymentFromAccountXPub(xpub, role, index)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	pub, err := icarus.PaymentPubFromXPub(child)
	if err != nil {
		return nil, err
	}
	addr, err := adapter.Address(pub, req.Network)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	wallet := req.WalletID
	if wallet == "" {
		wallet = req.ParentKeyRef
	}
	childRef := wallet
	if childRef != "" {
		childRef = childRef + "/" + req.Path
	} else {
		childRef = "cardano/" + req.Path
	}
	return &DerivedPublic{
		ParentKeyRef: wallet,
		ChildKeyRef:  childRef,
		Path:         req.Path,
		PublicKey:    append([]byte(nil), pub...),
		Address:      addr,
		Profile:      adapter.Name(),
		Network:      req.Network,
	}, nil
}

func (c *Client) derivePublicSlip10(req DerivePublicRequest, adapter chainplan.Adapter) (*DerivedPublic, error) {
	if len(req.Slip10RootShares) == 0 {
		return nil, fmt.Errorf("%w: slip10 root shares required for profile %q (P3-E2)", ErrInvalidRequest, adapter.Name())
	}
	th := req.Slip10Threshold
	if th == 0 {
		th = 2
	}
	sid := req.Slip10DeriveSessionID
	if sid == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		sid = "derive-" + hex.EncodeToString(b[:])
	}
	shares := make([]slip10mpc.RootShare, len(req.Slip10RootShares))
	for i, s := range req.Slip10RootShares {
		shares[i] = slip10mpc.RootShare{Index: s.Index, Data: append([]byte(nil), s.Data...)}
	}
	res, err := slip10mpc.DeriveSession(sid, shares, th, req.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	// Zero child seed in DerivePublic path — address/pubkey only (sign wrap is separate).
	slip10mpc.ZeroBytes(res.ChildSeed)

	addr, err := adapter.Address(res.PublicKey, req.Network)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	childRef := req.ParentKeyRef
	if childRef != "" {
		childRef = childRef + "/" + req.Path
	} else {
		childRef = "slip10/" + adapter.Name() + "/" + req.Path
	}
	return &DerivedPublic{
		ParentKeyRef: req.ParentKeyRef,
		ChildKeyRef:  childRef,
		Path:         req.Path,
		PublicKey:    append([]byte(nil), res.PublicKey...),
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
