// Package main implements a minimal file-backed Host for external SDK consumers.
// Accept persists queued intents and returns; ClaimAndRun executes; Wait/Get are read-only.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/libp2p/go-libp2p/core/host"
	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
	"github.com/moatsign/moatsign-mpc-sdk/nodewire"
	"github.com/moatsign/moatsign-mpc-sdk/p2p"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

// FileHost is the application-owned durable host.
type FileHost struct {
	mu      sync.Mutex
	dir     string
	tenant  string
	env     string
	routes  map[string]string
	idPath  string
	peer    host.Host
	wallets map[string]*mpcsdk.WalletInfo
	ops     map[string]*mpcsdk.SignResult
	handles map[string]*mpcsdk.OperationHandle
	plans   map[string]string // operationID → plan digest hex
	pending map[string]pendingSign
}

type pendingSign struct {
	Req      mpcsdk.SubmitSignRequest `json:"req"`
	WalletID string                   `json:"walletId"`
	Digest   string                   `json:"digest"`
}

func OpenFileHost(dir, tenant, env, idPath string, routes map[string]string) (*FileHost, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	h := &FileHost{
		dir: dir, tenant: tenant, env: env, idPath: idPath, routes: routes,
		wallets: map[string]*mpcsdk.WalletInfo{},
		ops:     map[string]*mpcsdk.SignResult{},
		handles: map[string]*mpcsdk.OperationHandle{},
		plans:   map[string]string{},
		pending: map[string]pendingSign{},
	}
	_ = h.load()
	return h, nil
}

func (h *FileHost) Scope() (protocol.TenantID, protocol.Environment) {
	return protocol.TenantID(h.tenant), protocol.Environment(h.env)
}

func (h *FileHost) Close() error {
	if h.peer != nil {
		return h.peer.Close()
	}
	return nil
}

func (h *FileHost) ensurePeer(ctx context.Context) (host.Host, error) {
	if h.peer != nil {
		return h.peer, nil
	}
	priv, _, err := p2p.LoadOrCreateIdentity(h.idPath)
	if err != nil {
		return nil, err
	}
	ph, err := p2p.NewHost(ctx, priv, "/ip4/127.0.0.1/tcp/0")
	if err != nil {
		return nil, err
	}
	h.peer = ph
	return ph, nil
}

func (h *FileHost) attempt(op, wallet, kind, input string) string {
	sum := sha256.Sum256([]byte(h.tenant + "|" + h.env + "|" + kind + "|" + wallet + "|" + op + "|" + input))
	return hex.EncodeToString(sum[:])
}

func planDigest(plan []byte) string {
	sum := sha256.Sum256(plan)
	return hex.EncodeToString(sum[:])
}

func (h *FileHost) CreateWallet(ctx context.Context, r mpcsdk.CreateWalletRequest) (*mpcsdk.WalletInfo, error) {
	h.mu.Lock()
	if w, ok := h.wallets[r.WalletID]; ok {
		h.mu.Unlock()
		return w, nil
	}
	h.mu.Unlock()

	ph, err := h.ensurePeer(ctx)
	if err != nil {
		return nil, err
	}
	var chain []byte
	if r.Kind == mpcsdk.WalletKindHDRoot {
		chain = make([]byte, 32)
		if _, err := rand.Read(chain); err != nil {
			return nil, err
		}
	}
	req := nodewire.Request{
		Tenant: h.tenant, Environment: h.env,
		Wallet: r.WalletID, Operation: r.OperationID,
		Attempt: h.attempt(r.OperationID, r.WalletID, "dkg", ""),
		Kind: "dkg", Epoch: 1, Members: r.Members, Signers: r.Members,
		Threshold: r.Threshold, Routes: h.routes, Algorithm: "ecdsa",
		ChainCode: chain,
	}
	resp, err := nodewire.Coordinate(ctx, ph, req)
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(resp.PublicKey)
	if err != nil {
		return nil, err
	}
	w := &mpcsdk.WalletInfo{
		WalletID: r.WalletID, KeyRef: r.WalletID, Kind: r.Kind,
		PublicKey: pub, ChainCode: chain, Epoch: 1, Threshold: r.Threshold,
		Members:     append([]string(nil), r.Members...),
		Environment: protocol.Environment(h.env), TenantID: protocol.TenantID(h.tenant),
	}
	h.mu.Lock()
	h.wallets[r.WalletID] = w
	h.mu.Unlock()
	return w, h.persist()
}

func (h *FileHost) GetPublic(_ context.Context, r mpcsdk.GetPublicRequest) (*mpcsdk.PublicKeyInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	w, ok := h.wallets[r.KeyRef]
	if !ok {
		return nil, fmt.Errorf("unknown key_ref %q", r.KeyRef)
	}
	addr, err := addressOf(w.PublicKey)
	if err != nil {
		return nil, err
	}
	return &mpcsdk.PublicKeyInfo{
		KeyRef: r.KeyRef, PublicKey: append([]byte(nil), w.PublicKey...),
		Address: addr, Profile: r.Profile, Network: r.Network,
	}, nil
}

// Accept persists a queued sign intent and returns. Same operation + same plan
// digests replay the existing handle; same id with a different plan is rejected.
func (h *FileHost) Accept(_ context.Context, r mpcsdk.SubmitSignRequest) (*mpcsdk.OperationHandle, error) {
	dig := planDigest(r.Plan)
	h.mu.Lock()
	defer h.mu.Unlock()

	if prev, ok := h.plans[r.OperationID]; ok {
		if prev != dig {
			return nil, fmt.Errorf("operation %q intent conflict: different plan", r.OperationID)
		}
		if ex, ok := h.handles[r.OperationID]; ok {
			cp := *ex
			return &cp, nil
		}
	}

	walletID := r.KeyRef
	w, ok := h.wallets[walletID]
	if !ok {
		if parent, _, cut := strings.Cut(r.KeyRef, "/"); cut {
			walletID = parent
			w, ok = h.wallets[parent]
		}
	}
	if !ok {
		return nil, fmt.Errorf("unknown key_ref %q", r.KeyRef)
	}
	_ = w

	var plan evm.TransferPlan
	if err := json.Unmarshal(r.Plan, &plan); err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	if _, err := evm.Prepare(plan); err != nil {
		return nil, err
	}

	handle := &mpcsdk.OperationHandle{OperationID: r.OperationID, Status: "queued"}
	h.plans[r.OperationID] = dig
	h.handles[r.OperationID] = handle
	h.pending[r.OperationID] = pendingSign{Req: r, WalletID: walletID, Digest: dig}
	h.ops[r.OperationID] = &mpcsdk.SignResult{OperationID: r.OperationID, Status: "queued"}
	if err := h.persistLocked(); err != nil {
		return nil, err
	}
	cp := *handle
	return &cp, nil
}

// ClaimAndRun executes one queued pending sign (host executor).
func (h *FileHost) ClaimAndRun(ctx context.Context) error {
	h.mu.Lock()
	var opID string
	var pend pendingSign
	for id, p := range h.pending {
		opID, pend = id, p
		break
	}
	if opID == "" {
		h.mu.Unlock()
		return nil
	}
	delete(h.pending, opID)
	if h.handles[opID] != nil {
		h.handles[opID].Status = "running"
	}
	if h.ops[opID] != nil {
		h.ops[opID].Status = "running"
	}
	_ = h.persistLocked()
	w := h.wallets[pend.WalletID]
	h.mu.Unlock()
	if w == nil {
		return fmt.Errorf("wallet missing for %s", pend.WalletID)
	}

	var plan evm.TransferPlan
	if err := json.Unmarshal(pend.Req.Plan, &plan); err != nil {
		return err
	}
	prepared, err := evm.Prepare(plan)
	if err != nil {
		return err
	}
	if len(prepared.Inputs) != 1 {
		return fmt.Errorf("want 1 signing input")
	}
	in := prepared.Inputs[0]

	ph, err := h.ensurePeer(ctx)
	if err != nil {
		return err
	}
	req := nodewire.Request{
		Tenant: h.tenant, Environment: h.env, Wallet: pend.WalletID,
		Operation: pend.Req.OperationID,
		Attempt:   h.attempt(pend.Req.OperationID, pend.WalletID, "sign", hex.EncodeToString(in.Payload)+":"+in.Path),
		Kind: "sign", Epoch: w.Epoch, Members: w.Members, Signers: w.Members,
		Threshold: w.Threshold, Routes: h.routes, Digest: in.Payload,
		Path: in.Path, ChainCode: w.ChainCode, Algorithm: "ecdsa",
	}
	resp, err := nodewire.Coordinate(ctx, ph, req)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(resp.Signature)
	if err != nil {
		return err
	}
	raw, err := evm.Assemble(plan, []evm.Signature{{InputID: in.InputID, Sig: sig}})
	if err != nil {
		return err
	}
	if err := evm.VerifySigned(raw, prepared.ExpectedSender); err != nil {
		return fmt.Errorf("independent verify: %w", err)
	}
	res := &mpcsdk.SignResult{
		OperationID: pend.Req.OperationID, Status: "succeeded",
		SignedTx: raw, Fingerprint: hex.EncodeToString(sig[:min(16, len(sig))]),
	}
	handle := &mpcsdk.OperationHandle{OperationID: pend.Req.OperationID, Status: "succeeded"}
	h.mu.Lock()
	h.ops[pend.Req.OperationID] = res
	h.handles[pend.Req.OperationID] = handle
	err = h.persistLocked()
	h.mu.Unlock()
	return err
}

func (h *FileHost) QueryOperation(_ context.Context, operationID string) (*mpcsdk.SignResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	res, ok := h.ops[operationID]
	if !ok {
		return nil, fmt.Errorf("unknown operation %q", operationID)
	}
	cp := *res
	return &cp, nil
}

type dump struct {
	Wallets map[string]*mpcsdk.WalletInfo      `json:"wallets"`
	Ops     map[string]*mpcsdk.SignResult      `json:"ops"`
	Handles map[string]*mpcsdk.OperationHandle `json:"handles"`
	Plans   map[string]string                  `json:"plans"`
	Pending map[string]pendingSign             `json:"pending"`
}

func (h *FileHost) persist() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.persistLocked()
}

func (h *FileHost) persistLocked() error {
	body, err := json.MarshalIndent(dump{
		Wallets: h.wallets, Ops: h.ops, Handles: h.handles,
		Plans: h.plans, Pending: h.pending,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(h.dir, "host-state.json"), body, 0o600)
}

func (h *FileHost) load() error {
	path := filepath.Join(h.dir, "host-state.json")
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var d dump
	if err := json.Unmarshal(body, &d); err != nil {
		return err
	}
	if d.Wallets != nil {
		h.wallets = d.Wallets
	}
	if d.Ops != nil {
		h.ops = d.Ops
	}
	if d.Handles != nil {
		h.handles = d.Handles
	}
	if d.Plans != nil {
		h.plans = d.Plans
	}
	if d.Pending != nil {
		h.pending = d.Pending
	}
	return nil
}

func addressOf(pub []byte) (string, error) {
	return evmAddressHex(pub)
}
