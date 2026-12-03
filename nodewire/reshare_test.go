package nodewire

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/libp2p/go-libp2p/core/host"
)

func TestNewResharePrepareRequest(t *testing.T) {
	digest := bytes.Repeat([]byte{0x11}, 32)
	req, err := NewResharePrepareRequest(
		"demo", "local", "wallet-1", "op-re-1", "att-re-1",
		1, 2, 2,
		[]string{"node-a", "node-b", "node-c"},
		digest,
		map[string]string{"node-a": "a", "node-b": "b", "node-c": "c"},
		"frost",
	)
	if err != nil {
		t.Fatal(err)
	}
	if req.Kind != "reshare" || req.FromEpoch != 1 || req.Epoch != 2 || req.Action != "prepare" {
		t.Fatalf("unexpected req: %+v", req)
	}
	if _, err := NewResharePrepareRequest(
		"demo", "local", "w", "op", "att", 1, 3, 2,
		[]string{"a", "b"}, digest, nil, "frost",
	); err == nil {
		t.Fatal("want reject when to != from+1")
	}
}

func TestCoordinateReshareCollectThenActivate(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	digest := bytes.Repeat([]byte{0x22}, 32)
	bind := bytes.Repeat([]byte{0x33}, 32)
	activated := 0
	callFn = func(_ context.Context, _ host.Host, _ string, req Request) (Response, error) {
		if req.Kind != "reshare" {
			t.Fatalf("Kind=%q", req.Kind)
		}
		if req.FromEpoch != 1 || req.Epoch != 2 {
			t.Fatalf("epochs from=%d to=%d", req.FromEpoch, req.Epoch)
		}
		switch req.Action {
		case "prepare", "start":
			return Response{State: "started"}, nil
		case "query":
			return Response{State: "succeeded", PublicKey: "pk-same", DescriptionDigest: digest}, nil
		case "activate":
			if !bytes.Equal(req.DescriptionDigest, digest) {
				t.Fatalf("activate digest mismatch")
			}
			activated++
			return Response{State: "succeeded", PublicKey: "pk-same", DescriptionDigest: digest}, nil
		default:
			return Response{}, errors.New(req.Action)
		}
	}

	got, err := Coordinate(context.Background(), nil, Request{
		Kind: "reshare", FromEpoch: 1, Epoch: 2, Threshold: 2,
		Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Digest: bind, Routes: map[string]string{"a": "a", "b": "b"},
	})
	if err != nil {
		t.Fatalf("Coordinate: %v", err)
	}
	if got.PublicKey != "pk-same" || activated != 2 {
		t.Fatalf("got %+v activated=%d", got, activated)
	}
}

func TestValidateReshareRequestRejects(t *testing.T) {
	bind := bytes.Repeat([]byte{1}, 32)
	base := Request{
		Kind: "reshare", FromEpoch: 1, Epoch: 2, Threshold: 2,
		Members: []string{"a", "b"}, Signers: []string{"a", "b"}, Digest: bind,
	}
	if err := ValidateReshareRequest(base); err != nil {
		t.Fatalf("base: %v", err)
	}
	bad := base
	bad.Epoch = 4
	if err := ValidateReshareRequest(bad); err == nil {
		t.Fatal("want epoch reject")
	}
	bad = base
	bad.Digest = []byte{1}
	if err := ValidateReshareRequest(bad); err == nil {
		t.Fatal("want digest reject")
	}
}
