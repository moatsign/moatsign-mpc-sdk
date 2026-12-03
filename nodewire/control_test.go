package nodewire

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	lcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestCoordinateSucceededWinsOverPeerFailure(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	var queries atomic.Int32
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		switch req.Action {
		case "prepare", "start":
			if addr == "bad" {
				return Response{}, errors.New("dial failed")
			}
			return Response{State: "started"}, nil
		case "query":
			queries.Add(1)
			if addr == "bad" {
				return Response{}, errors.New("dial failed")
			}
			return Response{State: "succeeded", Signature: "aabb", PublicKey: "pk"}, nil
		default:
			return Response{}, errors.New("unexpected action " + req.Action)
		}
	}

	got, err := Coordinate(context.Background(), nil, Request{
		Kind:    "sign",
		Signers: []string{"a", "b"},
		Routes:  map[string]string{"a": "good", "b": "bad"},
	})
	if err != nil {
		t.Fatalf("Coordinate: %v", err)
	}
	if got.State != "succeeded" || got.Signature != "aabb" {
		t.Fatalf("got %+v", got)
	}
	if queries.Load() == 0 {
		t.Fatal("expected query attempts")
	}
}

func TestCoordinateUnresolvedOnPartialStart(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if addr == "bad" {
			return Response{}, errors.New("unreachable")
		}
		switch req.Action {
		case "prepare", "start":
			return Response{State: "started"}, nil
		case "query":
			return Response{State: "started"}, nil
		default:
			return Response{}, nil
		}
	}

	_, err := Coordinate(context.Background(), nil, Request{
		Kind:    "sign",
		Signers: []string{"a", "b"},
		Routes:  map[string]string{"a": "good", "b": "bad"},
	})
	if !errors.Is(err, ErrUnresolved) {
		t.Fatalf("want ErrUnresolved, got %v", err)
	}
}

func TestCoordinateInconsistentSucceededFailsHard(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if req.Action != "query" && req.Action != "prepare" && req.Action != "start" {
			return Response{}, nil
		}
		if req.Action == "prepare" || req.Action == "start" {
			return Response{State: "started"}, nil
		}
		if addr == "a" {
			return Response{State: "succeeded", Signature: "aa", PublicKey: "pk1"}, nil
		}
		return Response{State: "succeeded", Signature: "bb", PublicKey: "pk1"}, nil
	}

	_, err := Coordinate(context.Background(), nil, Request{
		Kind:    "sign",
		Signers: []string{"a", "b"},
		Routes:  map[string]string{"a": "a", "b": "b"},
	})
	if err == nil || errors.Is(err, ErrUnresolved) {
		t.Fatalf("want inconsistent hard failure, got %v", err)
	}
}

func TestCoordinateDKGRequiresAllSaveConfirms(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	digest := []byte{1, 2, 3, 4}
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		switch req.Action {
		case "prepare", "start":
			if addr == "bad" {
				return Response{}, errors.New("dial")
			}
			return Response{State: "started"}, nil
		case "query":
			if addr == "bad" {
				return Response{}, errors.New("dial")
			}
			return Response{State: "succeeded", PublicKey: "deadbeef", DescriptionDigest: digest}, nil
		case "activate":
			return Response{State: "succeeded", PublicKey: "deadbeef"}, nil
		default:
			return Response{}, errors.New(req.Action)
		}
	}

	_, err := Coordinate(context.Background(), nil, Request{
		Kind:    "dkg",
		Members: []string{"a", "b"},
		Signers: []string{"a", "b"},
		Routes:  map[string]string{"a": "good", "b": "bad"},
	})
	if err == nil || !errors.Is(err, ErrUnresolved) {
		t.Fatalf("want unresolved when a party lacks save confirm, got %v", err)
	}
}

func TestCoordinateReshareAllConfirmsThenActivate(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	digest := []byte{7, 7, 7, 7}
	var sawFrom atomic.Int32
	activated := 0
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if req.Kind != "reshare" {
			t.Fatalf("want Kind=reshare, got %q", req.Kind)
		}
		if req.FromEpoch != 1 || req.Epoch != 2 {
			t.Fatalf("epochs From=%d Epoch=%d", req.FromEpoch, req.Epoch)
		}
		sawFrom.Add(1)
		switch req.Action {
		case "prepare", "start":
			return Response{State: "started"}, nil
		case "query":
			return Response{State: "succeeded", PublicKey: "pk-same", DescriptionDigest: digest}, nil
		case "activate":
			activated++
			return Response{State: "succeeded", PublicKey: "pk-same", DescriptionDigest: digest}, nil
		default:
			return Response{}, errors.New(req.Action)
		}
	}

	bind := bytes.Repeat([]byte{0x33}, 32)
	got, err := Coordinate(context.Background(), nil, Request{
		Kind: "reshare", FromEpoch: 1, Epoch: 2, Threshold: 2,
		Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Digest: bind, Routes: map[string]string{"a": "a", "b": "b"},
	})
	if err != nil {
		t.Fatalf("Coordinate reshare: %v", err)
	}
	if got.PublicKey != "pk-same" || activated != 2 || sawFrom.Load() == 0 {
		t.Fatalf("got %+v activated=%d saw=%d", got, activated, sawFrom.Load())
	}
}

func TestCollectReshareRejectsBadEpochs(t *testing.T) {
	_, err := CollectReshare(context.Background(), nil, Request{
		Kind: "reshare", FromEpoch: 1, Epoch: 3,
		Members: []string{"a"}, Signers: []string{"a"}, Routes: map[string]string{"a": "a"},
	})
	if err == nil || !strings.Contains(err.Error(), "FromEpoch+1") {
		t.Fatalf("want epoch validation error, got %v", err)
	}
}

func TestCoordinateDKGAllConfirmsThenActivate(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	digest := []byte{9, 9, 9, 9}
	activated := 0
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		switch req.Action {
		case "prepare", "start":
			return Response{State: "started"}, nil
		case "query":
			return Response{State: "succeeded", PublicKey: "aabb", DescriptionDigest: digest}, nil
		case "activate":
			if len(req.DescriptionDigest) == 0 {
				t.Fatalf("activate missing DescriptionDigest")
			}
			activated++
			return Response{State: "succeeded", PublicKey: "aabb"}, nil
		default:
			return Response{}, errors.New(req.Action)
		}
	}

	got, err := Coordinate(context.Background(), nil, Request{
		Kind:    "dkg",
		Members: []string{"a", "b", "c"},
		Signers: []string{"a", "b", "c"},
		Routes:  map[string]string{"a": "a", "b": "b", "c": "c"},
	})
	if err != nil {
		t.Fatalf("Coordinate: %v", err)
	}
	if got.PublicKey != "aabb" || activated != 3 {
		t.Fatalf("got %+v activated=%d", got, activated)
	}
}

func TestCollectDKGRejectsMismatchedDigest(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		switch req.Action {
		case "prepare", "start":
			return Response{State: "started"}, nil
		case "query":
			d := []byte{1}
			if addr == "b" {
				d = []byte{2}
			}
			return Response{State: "succeeded", PublicKey: "pk", DescriptionDigest: d}, nil
		default:
			return Response{}, errors.New(req.Action)
		}
	}

	_, err := CollectDKG(context.Background(), nil, Request{
		Kind:    "dkg",
		Members: []string{"a", "b"},
		Signers: []string{"a", "b"},
		Routes:  map[string]string{"a": "a", "b": "b"},
	})
	if err == nil || !strings.Contains(err.Error(), "description digest") {
		t.Fatalf("want digest mismatch, got %v", err)
	}
}

func TestValidateDKGRosterRejectsDuplicateAndMissing(t *testing.T) {
	if err := ValidateDKGRoster([]string{"a", "a", "b"}, []string{"a", "b"}); err == nil || !errors.Is(err, ErrDKGRoster) || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate frozen: %v", err)
	}
	if err := ValidateDKGRoster([]string{"a", "b", "c"}, []string{"a", "b"}); err == nil || !errors.Is(err, ErrDKGRoster) || !strings.Contains(err.Error(), "missing=c") {
		t.Fatalf("missing member: %v", err)
	}
	if err := ValidateDKGRoster([]string{"a", "b"}, []string{"a", "b", "b"}); err == nil || !strings.Contains(err.Error(), "duplicate participant") {
		t.Fatalf("duplicate participant: %v", err)
	}
}

func TestCollectDKGPartiesRejectsRosterBeforeCalls(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })
	var calls atomic.Int32
	callFn = func(context.Context, host.Host, string, Request) (Response, error) {
		calls.Add(1)
		return Response{}, nil
	}
	_, err := CollectDKGParties(context.Background(), nil, Request{
		Kind:    "dkg",
		Members: []string{"a", "b", "c"},
		Signers: []string{"a", "b"},
		Routes:  map[string]string{"a": "a", "b": "b"},
	})
	if err == nil || !errors.Is(err, ErrDKGRoster) {
		t.Fatalf("want roster error, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("roster mismatch must not call nodes, calls=%d", calls.Load())
	}
}

func TestCollectDKGPartiesReturnsPerMemberConfirms(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	privA, _, err := lcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB, _, err := lcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idA, err := peer.IDFromPrivateKey(privA)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := peer.IDFromPrivateKey(privB)
	if err != nil {
		t.Fatal(err)
	}
	addrA := "/ip4/127.0.0.1/tcp/1/p2p/" + idA.String()
	addrB := "/ip4/127.0.0.1/tcp/2/p2p/" + idB.String()
	digest := []byte{4, 5, 6}
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		name := "a"
		if addr == addrB {
			name = "b"
		}
		if req.Action != "query" {
			return Response{State: "started", MemberID: name}, nil
		}
		return Response{State: "succeeded", PublicKey: "aabb", DescriptionDigest: digest, MemberID: name}, nil
	}
	set, err := CollectDKGParties(context.Background(), nil, Request{
		Kind:    "dkg",
		Members: []string{"a", "b"},
		Signers: []string{"a", "b"},
		Routes:  map[string]string{"a": addrA, "b": addrB},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Confirms) != 2 || set.PublicKey != "aabb" {
		t.Fatalf("set %+v", set)
	}
	got := map[string]PartyConfirm{}
	for _, c := range set.Confirms {
		got[c.MemberID] = c
	}
	if got["a"].PeerID != idA.String() || got["b"].PeerID != idB.String() {
		t.Fatalf("peer ids %+v", got)
	}
	if string(got["a"].DescriptionDigest) != string(digest) || string(got["b"].DescriptionDigest) != string(digest) {
		t.Fatalf("digests not traced %+v", got)
	}
}

func TestActivateDKGReceiptsKeepsPartial(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })
	digest := []byte{9}
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if addr == "b" {
			return Response{MemberID: "b", Error: "not yet"}, nil
		}
		return Response{State: "succeeded", PublicKey: req.ExpectedPublicKey, DescriptionDigest: req.DescriptionDigest, MemberID: "a"}, nil
	}
	receipts, err := ActivateDKGReceipts(context.Background(), nil, Request{
		Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Routes:            map[string]string{"a": "a", "b": "b"},
		ExpectedPublicKey: "pk", DescriptionDigest: digest,
	})
	if err == nil || !errors.Is(err, ErrUnresolved) || !strings.Contains(err.Error(), "missing=b") {
		t.Fatalf("want partial unresolved, got %v", err)
	}
	if len(receipts) != 1 || receipts[0].MemberID != "a" {
		t.Fatalf("receipts %+v", receipts)
	}
}

func TestCollectDKGStopsOnUnrecoverable(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })
	var starts int
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if req.Action == "start" {
			starts++
		}
		if req.Action == "query" && addr == "b" {
			return Response{MemberID: "b", Unrecoverable: true}, nil
		}
		return Response{State: "started", MemberID: addr}, nil
	}
	_, err := CollectDKGParties(context.Background(), nil, Request{
		Kind: "dkg", Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Routes: map[string]string{"a": "a", "b": "b"},
	})
	if !errors.Is(err, ErrShareUnrecoverable) {
		t.Fatalf("want unrecoverable, got %v", err)
	}
	if starts != 2 {
		t.Fatalf("starts=%d", starts)
	}
}

func TestDiscardDKGReceiptsPartial(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })
	digest := []byte{4, 5}
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if addr == "b" {
			return Response{MemberID: "b", Error: "not yet"}, nil
		}
		return Response{State: "discarded", MemberID: "a", DescriptionDigest: append([]byte(nil), req.DescriptionDigest...)}, nil
	}
	receipts, err := DiscardDKGReceipts(context.Background(), nil, Request{
		Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Routes: map[string]string{"a": "a", "b": "b"}, DescriptionDigest: digest,
	})
	if err == nil || !errors.Is(err, ErrUnresolved) || len(receipts) != 1 || receipts[0].MemberID != "a" {
		t.Fatalf("receipts=%+v err=%v", receipts, err)
	}
}
