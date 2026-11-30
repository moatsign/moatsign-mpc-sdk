// Catalog slot 07 — in-memory Host implementing Host + HostInspector + HostPolicy.
//
// This is a teaching stub: no libp2p dial, no threshold ceremony, no persistence.
// Production apps must supply their own Host (see examples/mincaller and the
// external-caller integration guide). Do not copy signer-sim/runtimehost.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
)

// MemoryHost stores wallets / policies / ops in process memory.
type MemoryHost struct {
	tenant protocol.TenantID
	env    protocol.Environment

	mu       sync.Mutex
	wallets  map[string]*mpcsdk.WalletInfo
	policies map[string]mpcsdk.SigningPolicy
	ops      map[string]*mpcsdk.SignResult
}

// NewMemoryHost binds tenant + environment labels (must match Client.Open).
func NewMemoryHost(tenant, env string) *MemoryHost {
	return &MemoryHost{
		tenant:   protocol.TenantID(tenant),
		env:      protocol.Environment(env),
		wallets:  map[string]*mpcsdk.WalletInfo{},
		policies: map[string]mpcsdk.SigningPolicy{},
		ops:      map[string]*mpcsdk.SignResult{},
	}
}

func (h *MemoryHost) Scope() (protocol.TenantID, protocol.Environment) {
	return h.tenant, h.env
}

// CreateWallet registers metadata only (no real DKG).
func (h *MemoryHost) CreateWallet(_ context.Context, req mpcsdk.CreateWalletRequest) (*mpcsdk.WalletInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if req.WalletID == "" {
		return nil, fmt.Errorf("%w: wallet_id required", mpcsdk.ErrInvalidRequest)
	}
	if w, ok := h.wallets[req.WalletID]; ok {
		cp := *w
		return &cp, nil
	}
	w := &mpcsdk.WalletInfo{
		WalletID: req.WalletID, KeyRef: req.WalletID, Kind: req.Kind,
		PublicKey: []byte{0x04}, Threshold: req.Threshold, Members: append([]string(nil), req.Members...),
		Epoch: 1, Environment: h.env, TenantID: h.tenant,
	}
	h.wallets[req.WalletID] = w
	cp := *w
	return &cp, nil
}

func (h *MemoryHost) GetPublic(_ context.Context, req mpcsdk.GetPublicRequest) (*mpcsdk.PublicKeyInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	w, ok := h.wallets[req.KeyRef]
	if !ok {
		return nil, fmt.Errorf("%w: unknown key_ref", mpcsdk.ErrInvalidRequest)
	}
	return &mpcsdk.PublicKeyInfo{KeyRef: req.KeyRef, PublicKey: append([]byte(nil), w.PublicKey...), Address: "demo"}, nil
}

// Accept runs SigningPolicy first, then queues a fake result (no TSS).
func (h *MemoryHost) Accept(ctx context.Context, req mpcsdk.SubmitSignRequest) (*mpcsdk.OperationHandle, error) {
	if err := h.checkSigningPolicy(req.KeyRef, req.Profile, req.Network, req.Plan); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.wallets[req.KeyRef]; !ok {
		return nil, fmt.Errorf("%w: unknown key_ref", mpcsdk.ErrInvalidRequest)
	}
	sum := sha256.Sum256(req.Plan)
	h.ops[req.OperationID] = &mpcsdk.SignResult{
		OperationID: req.OperationID, Status: "queued",
		SignedTx: []byte(hex.EncodeToString(sum[:8])),
	}
	return &mpcsdk.OperationHandle{OperationID: req.OperationID, Status: "queued"}, nil
}

func (h *MemoryHost) QueryOperation(_ context.Context, opID string) (*mpcsdk.SignResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	op, ok := h.ops[opID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", mpcsdk.ErrInvalidRequest, mpcsdk.CodeOperationNotFound)
	}
	cp := *op
	return &cp, nil
}

// InspectWallet returns public metadata only (no shares / plaintext keys).
func (h *MemoryHost) InspectWallet(_ context.Context, req mpcsdk.InspectWalletRequest) (*mpcsdk.WalletInspection, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id := req.WalletID
	if id == "" {
		id = req.KeyRef
	}
	w, ok := h.wallets[id]
	if !ok {
		return nil, fmt.Errorf("%w: unknown wallet", mpcsdk.ErrInvalidRequest)
	}
	return &mpcsdk.WalletInspection{
		WalletID: w.WalletID, KeyRef: w.KeyRef, Engine: "ecdsa",
		Threshold: w.Threshold, N: len(w.Members), Epoch: w.Epoch,
		MemberFingerprints: []string{"fp-demo"}, HDModel: "bip32_nonhardened",
		ObservedAt: time.Now().UTC(),
	}, nil
}

// InspectRefs: historical reads the registry; fresh returns inspect_unavailable
// until live route probing is wired on the Host.
func (h *MemoryHost) InspectRefs(_ context.Context, req mpcsdk.InspectRefsRequest) (*mpcsdk.InspectRefsResult, error) {
	mode := req.Mode
	if mode == "" {
		mode = mpcsdk.InspectModeHistorical
	}
	if mode == mpcsdk.InspectModeFresh {
		return nil, fmt.Errorf("%w: fresh probe unavailable in example host", mpcsdk.ErrInspectUnavailable)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := &mpcsdk.InspectRefsResult{Mode: mode}
	now := time.Now().UTC()
	for _, ref := range req.KeyRefs {
		item := mpcsdk.InspectRefItem{KeyRef: ref, ObservedAt: now, Reason: "historical"}
		if w, ok := h.wallets[ref]; ok {
			item.Status = "registered"
			item.Threshold = w.Threshold
			item.AvailableNodes = len(w.Members)
		} else {
			item.Status = "unknown"
			item.Reason = "not registered"
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

func (h *MemoryHost) SetSigningPolicy(_ context.Context, req mpcsdk.SetSigningPolicyRequest) (*mpcsdk.SigningPolicy, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cur, ok := h.policies[req.WalletID]
	next := req.Policy
	next.WalletID = req.WalletID
	next.UpdatedAt = time.Now().UTC()
	if !ok {
		if req.ExpectedVersion != 0 {
			return nil, fmt.Errorf("%w: expected version mismatch", mpcsdk.ErrInvalidRequest)
		}
		next.Version = 1
	} else {
		if req.ExpectedVersion != 0 && req.ExpectedVersion != cur.Version {
			return nil, fmt.Errorf("%w: expected version %d have %d", mpcsdk.ErrInvalidRequest, req.ExpectedVersion, cur.Version)
		}
		next.Version = cur.Version + 1
	}
	h.policies[req.WalletID] = next
	cp := next
	return &cp, nil
}

func (h *MemoryHost) GetSigningPolicy(_ context.Context, req mpcsdk.GetSigningPolicyRequest) (*mpcsdk.SigningPolicy, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	pol, ok := h.policies[req.WalletID]
	if !ok {
		return nil, fmt.Errorf("%w: no signing policy", mpcsdk.ErrInvalidRequest)
	}
	cp := pol
	return &cp, nil
}

// checkSigningPolicy is consulted from Accept. No published policy → allow.
func (h *MemoryHost) checkSigningPolicy(walletID, profile, network string, plan []byte) error {
	h.mu.Lock()
	pol, ok := h.policies[walletID]
	h.mu.Unlock()
	if !ok {
		return nil
	}
	if len(pol.AllowedProfiles) > 0 {
		found := false
		for _, p := range pol.AllowedProfiles {
			if p == profile {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: profile %q not allowed", mpcsdk.ErrPolicyDenied, profile)
		}
	}
	if len(pol.AllowedNetworks) > 0 {
		found := false
		for _, n := range pol.AllowedNetworks {
			if n == network {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: network %q not allowed", mpcsdk.ErrPolicyDenied, network)
		}
	}
	needAmount := pol.MaxAmountAtomic != ""
	needMemo := pol.RequireMemoOrTag
	if !needAmount && !needMemo {
		return nil
	}
	facts, factsErr := transferfacts.Parse(plan)
	if needAmount {
		max := new(big.Int)
		if _, ok := max.SetString(pol.MaxAmountAtomic, 10); ok {
			if factsErr != nil && !errors.Is(factsErr, transferfacts.ErrUnsupportedPlan) {
				return fmt.Errorf("%w: plan facts invalid: %v", mpcsdk.ErrPolicyDenied, factsErr)
			}
			if factsErr == nil {
				if amt, ok := facts.AmountBig(); ok && amt.Cmp(max) > 0 {
					return fmt.Errorf("%w: amount exceeds max", mpcsdk.ErrPolicyDenied)
				}
			}
		}
	}
	if needMemo {
		if factsErr != nil && !errors.Is(factsErr, transferfacts.ErrUnsupportedPlan) {
			return fmt.Errorf("%w: plan facts invalid: %v", mpcsdk.ErrPolicyDenied, factsErr)
		}
		if factsErr == nil && !facts.HasMemoOrTag {
			return fmt.Errorf("%w: memo/tag required", mpcsdk.ErrPolicyDenied)
		}
	}
	_ = json.Valid(plan)
	return nil
}
