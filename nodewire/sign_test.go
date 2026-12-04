package nodewire

import (
	"bytes"
	"context"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"

	lcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/host/peerstore/pstoremem"
	"github.com/moatsign/moatsign-mpc-sdk/p2p"
)

func TestCallSignsVerifiableFrame(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	priv, _, err := lcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := p2p.NewHost(ctx, priv, "/ip4/127.0.0.1/tcp/0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if client.Peerstore().PrivKey(client.ID()) == nil {
		t.Fatal("libp2p host did not keep the identity private key")
	}

	var mu sync.Mutex
	var got []Request
	serverPriv, _, err := lcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, err := p2p.NewHost(ctx, serverPriv, "/ip4/127.0.0.1/tcp/0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetStreamHandler(ControlProtocol, func(s network.Stream) {
		defer s.Close()
		var req Request
		if err := p2p.RecvFrame(s, &req); err != nil {
			return
		}
		mu.Lock()
		got = append(got, req)
		mu.Unlock()
		_ = p2p.SendFrame(s, Response{State: "ok"})
	})

	preset := bytes.Repeat([]byte{0xab}, 32)
	resp, err := Call(ctx, client, dialAddrOf(t, server), Request{
		Action: "node_info",
		Tenant: "demo",
		Nonce:  preset,
		Sig:    bytes.Repeat([]byte{1}, 64),
		Ts:     1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.State != "ok" {
		t.Fatalf("resp %+v", resp)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("frames=%d", len(got))
	}
	frame := got[0]
	if bytes.Equal(frame.Nonce, preset) || frame.Ts == 1 {
		t.Fatalf("Call reused caller Ts/Nonce: ts=%d nonce=%x", frame.Ts, frame.Nonce)
	}
	if len(frame.Nonce) != 32 || len(frame.Sig) != 64 {
		t.Fatalf("nonce=%d sig=%d", len(frame.Nonce), len(frame.Sig))
	}
	pub := priv.GetPublic()
	digest, err := DigestForSign(frame)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := pub.Verify(digest, frame.Sig)
	if err != nil || !ok {
		t.Fatalf("verify ok=%v err=%v", ok, err)
	}
}

func TestCallRejectsMissingPrivKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	priv, _, err := lcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := pstoremem.NewPeerstore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ps.Close() })
	h := privKeylessHost{id: id, ps: ps}
	_, err = Call(ctx, h, "/ip4/127.0.0.1/tcp/1/p2p/"+id.String(), Request{Action: "query"})
	if err == nil || !strings.Contains(err.Error(), "missing identity private key") {
		t.Fatalf("err=%v", err)
	}
}

func TestBatchCallResignsEachHop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	priv, _, err := lcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := p2p.NewHost(ctx, priv, "/ip4/127.0.0.1/tcp/0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var mu sync.Mutex
	got := map[string][]Request{}
	serve := func(name string) (host.Host, string) {
		t.Helper()
		sp, _, err := lcrypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		h, err := p2p.NewHost(ctx, sp, "/ip4/127.0.0.1/tcp/0")
		if err != nil {
			t.Fatal(err)
		}
		h.SetStreamHandler(ControlProtocol, func(s network.Stream) {
			defer s.Close()
			var req Request
			if err := p2p.RecvFrame(s, &req); err != nil {
				return
			}
			mu.Lock()
			got[name] = append(got[name], req)
			mu.Unlock()
			_ = p2p.SendFrame(s, Response{State: "started", MemberID: name})
		})
		return h, dialAddrOf(t, h)
	}
	aHost, addrA := serve("a")
	defer aHost.Close()
	bHost, addrB := serve("b")
	defer bHost.Close()

	req := &Request{
		Signers: []string{"a", "b"},
		Routes:  map[string]string{"a": addrA, "b": addrB},
		Tenant:  "demo",
		Nonce:   bytes.Repeat([]byte{3}, 32),
	}
	results := make([]Response, 2)
	if err := batchCall(ctx, client, req, results, "prepare"); err != nil {
		t.Fatal(err)
	}
	if err := batchCall(ctx, client, req, results, "start"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got["a"]) != 2 || len(got["b"]) != 2 {
		t.Fatalf("frames a=%d b=%d", len(got["a"]), len(got["b"]))
	}
	pub := priv.GetPublic()
	seen := map[string]struct{}{}
	for _, name := range []string{"a", "b"} {
		if got[name][0].Action != "prepare" || got[name][1].Action != "start" {
			t.Fatalf("%s actions %+v %+v", name, got[name][0].Action, got[name][1].Action)
		}
		for _, frame := range got[name] {
			if bytes.Equal(frame.Nonce, req.Nonce) {
				t.Fatalf("%s reused the pre-set nonce", name)
			}
			digest, err := DigestForSign(frame)
			if err != nil {
				t.Fatal(err)
			}
			ok, err := pub.Verify(digest, frame.Sig)
			if err != nil || !ok {
				t.Fatalf("%s verify ok=%v err=%v", name, ok, err)
			}
			seen[string(frame.Nonce)] = struct{}{}
		}
	}
	if len(seen) != 4 {
		t.Fatalf("expected 4 distinct nonces, got %d", len(seen))
	}
	if bytes.Equal(got["a"][0].Nonce, got["b"][0].Nonce) {
		t.Fatal("prepare fan-out shared one nonce")
	}
}

type privKeylessHost struct {
	host.Host
	id peer.ID
	ps peerstore.Peerstore
}

func (h privKeylessHost) ID() peer.ID { return h.id }

func (h privKeylessHost) Peerstore() peerstore.Peerstore { return h.ps }

func dialAddrOf(t *testing.T, h host.Host) string {
	t.Helper()
	ai := peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()}
	mas, err := peer.AddrInfoToP2pAddrs(&ai)
	if err != nil || len(mas) == 0 {
		t.Fatalf("dial addrs: %v", err)
	}
	for _, m := range mas {
		if strings.Contains(m.String(), "/ip4/127.0.0.1/") {
			return m.String()
		}
	}
	return mas[0].String()
}
