package protocol_test

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

func TestMemberDigestGolden(t *testing.T) {
	b := protocol.MemberDigestBinding{
		Members: []protocol.NodeID{"mpc-b", "mpc-a"}, // unsorted input
	}
	d, err := b.Digest()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	// Same members in different order must match.
	d2, err := (protocol.MemberDigestBinding{
		Members: []protocol.NodeID{"mpc-a", "mpc-b"},
	}).Digest()
	if err != nil {
		t.Fatal(err)
	}
	if d != d2 {
		t.Fatalf("order sensitivity: %s vs %s", d.Hex(), d2.Hex())
	}
	wantHex := readGolden(t, "member_digest.hex")
	if d.Hex() != wantHex {
		t.Fatalf("member digest\n got %s\nwant %s\ncanonical %x", d.Hex(), wantHex, raw)
	}
}

func TestPrepareBindingGolden(t *testing.T) {
	plan, err := hex.DecodeString("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	b := protocol.PrepareBinding{
		TenantID:          "demo",
		Environment:       "local",
		WalletID:          "wallet-1",
		CallerScope:       "signer-sim",
		OperationKind:     protocol.OpKindSign,
		OperationID:       "sign-task-1",
		AttemptID:         "attempt-1",
		SessionID:         "session-1",
		Epoch:             1,
		CoordinatorPeerID: "12D3KooWCoordinatorPeerID0001",
		Members:           []protocol.NodeID{"mpc-b", "mpc-a"},
		Path:              "0/0",
		PlanDigest:        plan,
		InputID:           "0",
		AuthorizationUntil: 1_700_000_000_000,
	}
	d, err := b.Digest()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	wantHex := readGolden(t, "prepare_binding.hex")
	if d.Hex() != wantHex {
		t.Fatalf("prepare digest\n got %s\nwant %s\ncanonical %x", d.Hex(), wantHex, raw)
	}
	// Duplicate member must not change digest (set semantics).
	b.Members = []protocol.NodeID{"mpc-a", "mpc-b", "mpc-a"}
	d2, err := b.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if d != d2 {
		t.Fatalf("duplicate member changed digest")
	}
}

func TestPrepareBindingRejectsBadTenant(t *testing.T) {
	b := protocol.PrepareBinding{
		TenantID:          " demo",
		Environment:       "local",
		WalletID:          "wallet-1",
		CallerScope:       "signer-sim",
		OperationKind:     protocol.OpKindSign,
		OperationID:       "sign-task-1",
		AttemptID:         "attempt-1",
		SessionID:         "session-1",
		Epoch:             1,
		CoordinatorPeerID: "peer",
		Members:           []protocol.NodeID{"mpc-a"},
	}
	if _, err := b.Digest(); err == nil {
		t.Fatal("expected tenant rejection")
	}
}

func TestPrepareBindingRejectsBadPath(t *testing.T) {
	b := protocol.PrepareBinding{
		TenantID:          "demo",
		Environment:       "local",
		WalletID:          "wallet-1",
		CallerScope:       "signer-sim",
		OperationKind:     protocol.OpKindSign,
		OperationID:       "sign-task-1",
		AttemptID:         "attempt-1",
		SessionID:         "session-1",
		Epoch:             1,
		CoordinatorPeerID: "peer",
		Members:           []protocol.NodeID{"mpc-a"},
		Path:              "0/01",
	}
	if _, err := b.Digest(); err == nil {
		t.Fatal("expected path rejection")
	}
}

func readGolden(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("testdata", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	frame := protocol.PrepareFrame{
		Header: protocol.Header{
			Version:  protocol.ProtocolVersion,
			Type:     protocol.FramePrepare,
			TenantID: "demo",
		},
		Environment:       "local",
		WalletID:          "wallet-1",
		CallerScope:       "signer-sim",
		OperationKind:     protocol.OpKindSign,
		OperationID:       "sign-task-1",
		AttemptID:         "attempt-1",
		SessionID:         "session-1",
		Epoch:             1,
		CoordinatorPeerID: "peer",
		Members:           []protocol.NodeID{"mpc-a", "mpc-b"},
		Path:              "0/0",
		BindingDigestHex:  "deadbeef",
	}
	if err := protocol.WriteFrame(&buf, frame); err != nil {
		t.Fatal(err)
	}
	var got protocol.PrepareFrame
	if err := protocol.ReadFrame(&buf, &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != protocol.FramePrepare || got.TenantID != "demo" || got.Path != "0/0" {
		t.Fatalf("%+v", got)
	}
}
