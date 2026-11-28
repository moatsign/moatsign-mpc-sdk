package mpcsdk_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/internal/hd"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

func TestOpenRequiresTenant(t *testing.T) {
	_, err := mpcsdk.Open(mpcsdk.Config{})
	if !errors.Is(err, mpcsdk.ErrTenantRequired) {
		t.Fatalf("got %v", err)
	}
}

func TestOpenBindsTenant(t *testing.T) {
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.TenantID() != "demo" {
		t.Fatalf("tenant %q", c.TenantID())
	}
	if c.Environment() != "local" {
		t.Fatalf("env %q", c.Environment())
	}
}

// recordingHost implements mpcsdk.Host. Wait/QueryOperation are read-only —
// claim/execute live only on the application worker, never on this surface.
type recordingHost struct {
	mu      sync.Mutex
	tenant  protocol.TenantID
	env     protocol.Environment
	wallets map[string]*mpcsdk.WalletInfo
	pubs    map[string]*mpcsdk.PublicKeyInfo
	ops     map[string]*mpcsdk.SignResult
	accepts int
	queries int
}

func newRecordingHost() *recordingHost {
	return &recordingHost{
		tenant:  "demo",
		env:     "local",
		wallets: map[string]*mpcsdk.WalletInfo{},
		pubs:    map[string]*mpcsdk.PublicKeyInfo{},
		ops:     map[string]*mpcsdk.SignResult{},
	}
}

func (h *recordingHost) Scope() (protocol.TenantID, protocol.Environment) {
	return h.tenant, h.env
}

func (h *recordingHost) CreateWallet(_ context.Context, req mpcsdk.CreateWalletRequest) (*mpcsdk.WalletInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if w, ok := h.wallets[req.WalletID]; ok {
		return cloneWallet(w), nil
	}
	w := &mpcsdk.WalletInfo{
		WalletID:    req.WalletID,
		KeyRef:      req.WalletID,
		Kind:        req.Kind,
		PublicKey:   bytes.Repeat([]byte{0x02}, 65),
		Threshold:   req.Threshold,
		Members:     append([]string(nil), req.Members...),
		Epoch:       1,
		TenantID:    h.tenant,
		Environment: h.env,
	}
	h.wallets[req.WalletID] = w
	h.pubs[req.WalletID] = &mpcsdk.PublicKeyInfo{
		KeyRef:    req.WalletID,
		PublicKey: append([]byte(nil), w.PublicKey...),
		Address:   "0xhost",
		Profile:   req.Profile,
	}
	return cloneWallet(w), nil
}

func (h *recordingHost) GetPublic(_ context.Context, req mpcsdk.GetPublicRequest) (*mpcsdk.PublicKeyInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.pubs[req.KeyRef]
	if !ok {
		return nil, mpcsdk.ErrInvalidRequest
	}
	out := *p
	out.PublicKey = append([]byte(nil), p.PublicKey...)
	return &out, nil
}

func (h *recordingHost) Accept(_ context.Context, req mpcsdk.SubmitSignRequest) (*mpcsdk.OperationHandle, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.accepts++
	if existing, ok := h.ops[req.OperationID]; ok {
		return &mpcsdk.OperationHandle{OperationID: req.OperationID, Status: existing.Status, TenantID: h.tenant}, nil
	}
	h.ops[req.OperationID] = &mpcsdk.SignResult{OperationID: req.OperationID, Status: "queued"}
	return &mpcsdk.OperationHandle{OperationID: req.OperationID, Status: "queued", TenantID: h.tenant}, nil
}

func (h *recordingHost) QueryOperation(_ context.Context, operationID string) (*mpcsdk.SignResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.queries++
	r, ok := h.ops[operationID]
	if !ok {
		return nil, mpcsdk.ErrInvalidRequest
	}
	out := *r
	out.SignedTx = append([]byte(nil), r.SignedTx...)
	return &out, nil
}

// markSucceeded simulates the host worker completing work off the Wait path.
func (h *recordingHost) markSucceeded(id string, signed []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ops[id] = &mpcsdk.SignResult{OperationID: id, Status: "succeeded", SignedTx: append([]byte(nil), signed...)}
}

func cloneWallet(w *mpcsdk.WalletInfo) *mpcsdk.WalletInfo {
	out := *w
	out.PublicKey = append([]byte(nil), w.PublicKey...)
	out.Members = append([]string(nil), w.Members...)
	return &out
}

func TestPublicAPIsRequireHost(t *testing.T) {
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	_, err = c.CreateWallet(ctx, mpcsdk.CreateWalletRequest{
		OperationID: "op-1", WalletID: "w1", Kind: mpcsdk.WalletKindHDRoot, Members: []string{"a", "b"}, Threshold: 2,
	})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("CreateWallet without host: %v", err)
	}
	_, err = c.GetPublic(ctx, mpcsdk.GetPublicRequest{KeyRef: "k1"})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("GetPublic without host: %v", err)
	}
	_, err = c.SubmitSign(ctx, mpcsdk.SubmitSignRequest{OperationID: "sign-1", KeyRef: "k1", Plan: []byte(`{}`)})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("SubmitSign without host: %v", err)
	}
	_, err = c.Wait(ctx, mpcsdk.WaitRequest{OperationID: "sign-1"})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("Wait without host: %v", err)
	}
}

func TestPublicAPIsWithHost(t *testing.T) {
	host := newRecordingHost()
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo", Environment: "local", Host: host})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	w, err := c.CreateWallet(ctx, mpcsdk.CreateWalletRequest{
		OperationID: "op-1", WalletID: "w1", Kind: mpcsdk.WalletKindSingleKey,
		Members: []string{"a", "b", "c"}, Threshold: 2, Profile: "evm",
	})
	if err != nil || w.WalletID != "w1" || w.Threshold != 2 {
		t.Fatalf("CreateWallet: %+v %v", w, err)
	}
	pub, err := c.GetPublic(ctx, mpcsdk.GetPublicRequest{KeyRef: "w1"})
	if err != nil || !bytes.Equal(pub.PublicKey, w.PublicKey) {
		t.Fatalf("GetPublic: %+v %v", pub, err)
	}

	handle, err := c.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
		OperationID: "sign-1", KeyRef: "w1", Plan: []byte("digest-or-plan"),
	})
	if err != nil || handle.Status != "queued" || handle.OperationID != "sign-1" {
		t.Fatalf("SubmitSign: %+v %v", handle, err)
	}
	if host.accepts != 1 {
		t.Fatalf("accepts=%d", host.accepts)
	}

	// Wait must only QueryOperation — never claim/execute. Complete via worker.
	done := make(chan *mpcsdk.SignResult, 1)
	go func() {
		res, err := c.Wait(ctx, mpcsdk.WaitRequest{OperationID: "sign-1"})
		if err != nil {
			t.Errorf("Wait: %v", err)
			return
		}
		done <- res
	}()
	time.Sleep(150 * time.Millisecond)
	host.markSucceeded("sign-1", []byte("signed-tx"))
	select {
	case res := <-done:
		if res.Status != "succeeded" || !bytes.Equal(res.SignedTx, []byte("signed-tx")) {
			t.Fatalf("Wait result: %+v", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wait timed out")
	}
	if host.queries < 1 {
		t.Fatal("Wait did not query")
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		host.markSucceeded("sign-2", []byte("s2"))
	}()
	ctx2, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	planRes, err := c.SignPlan(ctx2, mpcsdk.SubmitSignRequest{
		OperationID: "sign-2", KeyRef: "w1", Plan: []byte("p2"),
	})
	if err != nil || planRes.Status != "succeeded" || !bytes.Equal(planRes.SignedTx, []byte("s2")) {
		t.Fatalf("SignPlan: %+v %v", planRes, err)
	}
}

func TestDerivePublicOffline(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatal(err)
	}
	parent, chain := accountNode(t, seed, []uint32{44, 60, 0})

	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	got, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		ParentKeyRef: "hd/root",
		ParentPub:    parent,
		ChainCode:    chain,
		Path:         "0/0",
		Profile:      "evm",
		Network:      "anvil",
	})
	if err != nil {
		t.Fatal(err)
	}
	direct, err := hd.DerivePublic(parent, chain, "0/0")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.PublicKey, direct.Uncompressed) {
		t.Fatalf("pubkey mismatch")
	}
	evm, err := chainplan.Lookup("evm")
	if err != nil {
		t.Fatal(err)
	}
	wantAddr, err := evm.Address(direct.Uncompressed, "anvil")
	if err != nil {
		t.Fatal(err)
	}
	if !evm.AddressesEqual(got.Address, wantAddr, "anvil") {
		t.Fatalf("address sdk=%s adapter=%s hd_evm=%s", got.Address, wantAddr, direct.Address)
	}
	if got.Path != "0/0" {
		t.Fatalf("path %s", got.Path)
	}
	if got.ChildKeyRef != "hd/root/0/0" {
		t.Fatalf("child ref %s", got.ChildKeyRef)
	}
}

func accountNode(t *testing.T, seed []byte, hardened []uint32) (pub, chain []byte) {
	t.Helper()
	node, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range hardened {
		node, err = node.Derive(i + hdkeychain.HardenedKeyStart)
		if err != nil {
			t.Fatal(err)
		}
	}
	pubNode, err := node.Neuter()
	if err != nil {
		t.Fatal(err)
	}
	raw := base58.Decode(pubNode.String())
	if len(raw) < 78 {
		t.Fatalf("xpub decode len %d", len(raw))
	}
	chain = append([]byte(nil), raw[13:45]...)
	comp := append([]byte(nil), raw[45:78]...)
	ext := hdkeychain.NewExtendedKey(
		chaincfg.MainNetParams.HDPublicKeyID[:],
		comp,
		chain,
		[]byte{0, 0, 0, 0},
		0,
		0,
		false,
	)
	ec, err := ext.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	return ec.SerializeUncompressed(), chain
}
