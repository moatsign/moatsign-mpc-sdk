package nodewire

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
)

// DefaultProbeTimeout is the per-address Connect budget when the parent
// context has no shorter deadline.
const DefaultProbeTimeout = time.Second

// RouteProbe is one configured member's Connect-only reachability sample.
// It never carries shares, seeds, or control-plane RPC results.
type RouteProbe struct {
	Member    string
	Reachable bool
	LatencyMs int64
	Error     string
}

// ProbeRoutes dials each routes entry with ProbeDial (Connect only).
// Empty member names and empty multiaddrs are skipped as unreachable rows.
// Identical multiaddrs are dialed once and the result is reused. Results are
// sorted by Member.
//
// A nil or empty routes map returns an empty slice.
func ProbeRoutes(ctx context.Context, h host.Host, routes map[string]string) ([]RouteProbe, error) {
	return probeRoutes(ctx, h, routes, ProbeDial)
}

func probeRoutes(ctx context.Context, h host.Host, routes map[string]string, dial func(context.Context, host.Host, string) error) ([]RouteProbe, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(routes) == 0 {
		return []RouteProbe{}, nil
	}
	members := make([]string, 0, len(routes))
	for member := range routes {
		member = strings.TrimSpace(member)
		if member == "" {
			continue
		}
		members = append(members, member)
	}
	sort.Strings(members)

	type dialResult struct {
		err       error
		latencyMs int64
	}
	cache := map[string]dialResult{}
	out := make([]RouteProbe, 0, len(members))
	for _, member := range members {
		addr := strings.TrimSpace(routes[member])
		if addr == "" {
			out = append(out, RouteProbe{
				Member: member,
				Error:  "missing multiaddr",
			})
			continue
		}
		cached, ok := cache[addr]
		if !ok {
			pctx, cancel := context.WithTimeout(ctx, probeTimeout(ctx))
			start := time.Now()
			err := dial(pctx, h, addr)
			elapsed := time.Since(start).Milliseconds()
			cancel()
			if elapsed < 0 {
				elapsed = 0
			}
			cached = dialResult{err: err}
			if err == nil {
				cached.latencyMs = elapsed
			}
			cache[addr] = cached
		}
		item := RouteProbe{Member: member, LatencyMs: cached.latencyMs}
		if cached.err == nil {
			item.Reachable = true
		} else {
			item.Error = shortProbeErr(cached.err)
		}
		out = append(out, item)
	}
	return out, nil
}

func probeTimeout(ctx context.Context) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		remain := time.Until(dl)
		if remain > 0 && remain < DefaultProbeTimeout {
			return remain
		}
	}
	return DefaultProbeTimeout
}

func shortProbeErr(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	if msg == "" {
		return "unreachable"
	}
	if len(msg) > 160 {
		return msg[:160]
	}
	return msg
}
