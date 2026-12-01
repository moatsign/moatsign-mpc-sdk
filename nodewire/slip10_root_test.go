package nodewire

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/libp2p/go-libp2p/core/host"
)

func TestDistributeAndCollectSlip10RootShares(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })

	store := map[string]Slip10RootShare{}
	var mu sync.Mutex
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		name := ""
		for n, a := range req.Routes {
			if a == addr {
				name = n
				break
			}
		}
		switch req.Action {
		case ActionPutSlip10Root:
			if req.Slip10ShareIndex < 1 || len(req.Slip10ShareData) == 0 {
				return Response{Error: "bad share"}, nil
			}
			mu.Lock()
			store[name] = Slip10RootShare{Index: req.Slip10ShareIndex, Data: append([]byte(nil), req.Slip10ShareData...)}
			mu.Unlock()
			return Response{State: "succeeded", MemberID: name, DescriptionDigest: req.DescriptionDigest}, nil
		case ActionGetSlip10Root:
			mu.Lock()
			s, ok := store[name]
			mu.Unlock()
			if !ok {
				return Response{Error: "missing"}, nil
			}
			return Response{
				State: "succeeded", MemberID: name,
				DescriptionDigest: req.DescriptionDigest,
				Slip10ShareIndex:  s.Index,
				Slip10ShareData:   append([]byte(nil), s.Data...),
			}, nil
		default:
			return Response{}, errors.New("unexpected " + req.Action)
		}
	}

	digest := bytes.Repeat([]byte{0xab}, 32)
	shares := []Slip10RootShare{
		{Index: 1, Data: []byte("share-a-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")},
		{Index: 2, Data: []byte("share-b-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")},
		{Index: 3, Data: []byte("share-c-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")},
	}
	req := Request{
		Tenant: "demo", Environment: "local", Wallet: "w-hd",
		Operation: "op", Attempt: "att-1", Epoch: 1, Threshold: 2,
		Members: []string{"mpc-a", "mpc-b", "mpc-c"},
		Routes: map[string]string{
			"mpc-a": "addr-a", "mpc-b": "addr-b", "mpc-c": "addr-c",
		},
		DescriptionDigest: digest,
	}
	if err := DistributeSlip10RootShares(context.Background(), nil, req, shares); err != nil {
		t.Fatalf("Distribute: %v", err)
	}
	got, err := CollectSlip10RootShares(context.Background(), nil, req)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d shares, want threshold 2", len(got))
	}
	// Sorted member order → mpc-a, mpc-b first.
	if got[0].Index != 1 || got[1].Index != 2 {
		t.Fatalf("unexpected indices %+v", got)
	}
	if !bytes.Equal(got[0].Data, shares[0].Data) || !bytes.Equal(got[1].Data, shares[1].Data) {
		t.Fatalf("share data mismatch")
	}
}

func TestCollectSlip10RootSharesBelowThreshold(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if addr == "addr-a" {
			return Response{State: "succeeded", MemberID: "mpc-a", Slip10ShareIndex: 1, Slip10ShareData: []byte("x")}, nil
		}
		return Response{}, errors.New("dial failed")
	}
	_, err := CollectSlip10RootShares(context.Background(), nil, Request{
		Threshold: 2, Members: []string{"mpc-a", "mpc-b"},
		Routes:            map[string]string{"mpc-a": "addr-a", "mpc-b": "addr-b"},
		DescriptionDigest: []byte("digest"),
	})
	if err == nil || !errors.Is(err, ErrUnresolved) {
		t.Fatalf("want ErrUnresolved, got %v", err)
	}
}
