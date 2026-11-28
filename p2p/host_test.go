package p2p_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/moatsign/moatsign-mpc-sdk/p2p"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

func TestTwoHostsExchangePrepare(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	privA, idA, err := p2p.LoadOrCreateIdentity(filepath.Join(dir, "a.key"))
	if err != nil {
		t.Fatal(err)
	}
	privB, idB, err := p2p.LoadOrCreateIdentity(filepath.Join(dir, "b.key"))
	if err != nil {
		t.Fatal(err)
	}
	if idA == idB {
		t.Fatal("expected distinct peer identities")
	}

	// Reload should return the same peer ID.
	_, idA2, err := p2p.LoadIdentity(filepath.Join(dir, "a.key"))
	if err != nil {
		t.Fatal(err)
	}
	if idA2 != idA {
		t.Fatalf("reloaded peer id %s != %s", idA2, idA)
	}

	hostA, err := p2p.NewHost(ctx, privA, "/ip4/127.0.0.1/tcp/0")
	if err != nil {
		t.Fatal(err)
	}
	defer hostA.Close()

	hostB, err := p2p.NewHost(ctx, privB, "/ip4/127.0.0.1/tcp/0")
	if err != nil {
		t.Fatal(err)
	}
	defer hostB.Close()

	got := make(chan protocol.PrepareFrame, 1)
	errCh := make(chan error, 1)
	p2p.SetHandler(hostB, func(s network.Stream) {
		defer s.Close()
		var frame protocol.PrepareFrame
		if err := p2p.RecvFrame(s, &frame); err != nil {
			errCh <- err
			return
		}
		got <- frame
	})

	info := peer.AddrInfo{ID: hostB.ID(), Addrs: hostB.Addrs()}
	stream, err := p2p.ConnectAndOpenStream(ctx, hostA, info)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	want := protocol.PrepareFrame{
		Header: protocol.Header{
			Version:  protocol.ProtocolVersion,
			Type:     protocol.FramePrepare,
			TenantID: "demo",
		},
		Environment:       "local",
		WalletID:          "wallet-1",
		CallerScope:       "signer-sim",
		OperationKind:     protocol.OpKindSign,
		OperationID:       "op-1",
		AttemptID:         "attempt-1",
		SessionID:         "session-1",
		Epoch:             1,
		CoordinatorPeerID: protocol.CoordinatorPeerID(hostA.ID().String()),
		Members:           []protocol.NodeID{"mpc-a", "mpc-b"},
		BindingDigestHex:  "00",
	}
	if err := p2p.SendFrame(stream, want); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-errCh:
		t.Fatalf("handler: %v", err)
	case frame := <-got:
		if frame.Type != protocol.FramePrepare {
			t.Fatalf("type %q", frame.Type)
		}
		if frame.TenantID != "demo" {
			t.Fatalf("tenant %q", frame.TenantID)
		}
		if frame.AttemptID != want.AttemptID {
			t.Fatalf("attempt %q", frame.AttemptID)
		}
		if frame.SessionID != want.SessionID {
			t.Fatalf("session %q", frame.SessionID)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for prepare frame")
	}
}
