package nodewire

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
)

func TestFetchNodeInfoSuccess(t *testing.T) {
	t.Parallel()
	restore := SetControlCall(func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if addr != "/ok" {
			t.Fatalf("addr=%q", addr)
		}
		if req.Action != ActionNodeInfo || req.Tenant != "demo" || req.Environment != "local" {
			t.Fatalf("req=%+v", req)
		}
		info := NodeInfo{
			NodeName:     "mpc-a",
			Environment:  "local",
			Build:        NodeBuildInfo{Version: "0.0.0-test"},
			Engines:      []NodeEngine{{ID: "tss", EngineVersion: "tss-lib/v3.0.0"}},
			ProcessReady: true,
		}
		return Response{MemberID: "mpc-a", NodeInfo: &info}, nil
	})
	defer restore()

	got, err := FetchNodeInfo(context.Background(), nil, "/ok", "demo", "local")
	if err != nil {
		t.Fatal(err)
	}
	if got.NodeName != "mpc-a" || !got.ProcessReady || len(got.Engines) != 1 {
		t.Fatalf("got=%+v", got)
	}
}

func TestFetchNodeInfoMissingBody(t *testing.T) {
	t.Parallel()
	restore := SetControlCall(func(_ context.Context, _ host.Host, _ string, _ Request) (Response, error) {
		return Response{MemberID: "mpc-a"}, nil
	})
	defer restore()
	_, err := FetchNodeInfo(context.Background(), nil, "/ok", "demo", "local")
	if err == nil || !strings.Contains(err.Error(), "missing body") {
		t.Fatalf("err=%v", err)
	}
}

func TestFetchNodeInfoCallError(t *testing.T) {
	t.Parallel()
	restore := SetControlCall(func(_ context.Context, _ host.Host, _ string, _ Request) (Response, error) {
		return Response{}, errors.New("dial failed")
	})
	defer restore()
	_, err := FetchNodeInfo(context.Background(), nil, "/ok", "demo", "local")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestFetchNodeInfoCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := FetchNodeInfo(ctx, nil, "/ok", "demo", "local")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

func TestFetchNodeInfoRequiresAddr(t *testing.T) {
	t.Parallel()
	_, err := FetchNodeInfo(context.Background(), nil, "  ", "demo", "local")
	if err == nil {
		t.Fatal("expected addr error")
	}
}

func TestFetchNodeInfoRespectsTimeoutContext(t *testing.T) {
	t.Parallel()
	restore := SetControlCall(func(ctx context.Context, _ host.Host, _ string, _ Request) (Response, error) {
		select {
		case <-ctx.Done():
			return Response{}, ctx.Err()
		case <-time.After(2 * time.Second):
			return Response{}, errors.New("should have timed out")
		}
	})
	defer restore()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := FetchNodeInfo(ctx, nil, "/ok", "demo", "local")
	if err == nil {
		t.Fatal("expected timeout")
	}
}
