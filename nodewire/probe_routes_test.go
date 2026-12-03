package nodewire

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
)

func TestProbeRoutesEmpty(t *testing.T) {
	t.Parallel()
	got, err := ProbeRoutes(context.Background(), nil, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("nil map: got=%v err=%v", got, err)
	}
	got, err = ProbeRoutes(context.Background(), nil, map[string]string{})
	if err != nil || len(got) != 0 {
		t.Fatalf("empty map: got=%v err=%v", got, err)
	}
}

func TestProbeRoutesDedupAndSort(t *testing.T) {
	t.Parallel()
	var dials atomic.Int32
	dial := func(_ context.Context, _ host.Host, addr string) error {
		dials.Add(1)
		if addr == "/bad" {
			return errors.New("down")
		}
		time.Sleep(2 * time.Millisecond)
		return nil
	}
	got, err := probeRoutes(context.Background(), nil, map[string]string{
		"b": "/ok",
		"a": "/ok",
		"c": "/bad",
		"":  "/ok",
		"d": "",
	}, dial)
	if err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 2 {
		t.Fatalf("dials=%d want 2 (dedup /ok + /bad)", dials.Load())
	}
	if len(got) != 4 {
		t.Fatalf("len=%d want 4 (skip empty member): %+v", len(got), got)
	}
	if got[0].Member != "a" || !got[0].Reachable || got[0].LatencyMs <= 0 {
		t.Fatalf("a = %+v", got[0])
	}
	if got[1].Member != "b" || !got[1].Reachable {
		t.Fatalf("b = %+v", got[1])
	}
	if got[2].Member != "c" || got[2].Reachable || got[2].Error == "" {
		t.Fatalf("c = %+v", got[2])
	}
	if got[3].Member != "d" || got[3].Reachable || got[3].Error != "missing multiaddr" {
		t.Fatalf("d = %+v", got[3])
	}
}

func TestProbeRoutesRespectsCanceledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ProbeRoutes(ctx, nil, map[string]string{"a": "/x"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

func TestProbeRoutesPerHopTimeout(t *testing.T) {
	t.Parallel()
	dial := func(ctx context.Context, _ host.Host, _ string) error {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatal("missing deadline")
		}
		if remain := time.Until(dl); remain > DefaultProbeTimeout+50*time.Millisecond || remain <= 0 {
			t.Fatalf("remain=%v", remain)
		}
		return errors.New("timeout-path")
	}
	got, err := probeRoutes(context.Background(), nil, map[string]string{"n": "/x"}, dial)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Reachable {
		t.Fatalf("%+v", got)
	}
}
