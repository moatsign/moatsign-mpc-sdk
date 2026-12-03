package nodewire

import (
	"context"
	"fmt"
	"strings"

	"github.com/libp2p/go-libp2p/core/host"
)

// NodeInfo is the Host-side mirror of 07 ctrlwire.SafeNodeInfo.
// Whitelist only: no shares, ciphertext, Slip10, or wallet material.
type NodeInfo struct {
	NodeName     string        `json:"node_name"`
	DisplayName  string        `json:"display_name,omitempty"`
	Environment  string        `json:"environment"`
	Build        NodeBuildInfo `json:"build"`
	StartedAt    string        `json:"started_at"`
	UptimeSec    int64         `json:"uptime_sec"`
	Protocols    NodeProtocols `json:"protocols"`
	Engines      []NodeEngine  `json:"engines"`
	Resources    NodeResources `json:"resources"`
	Load         NodeLoad      `json:"load"`
	ProcessReady bool          `json:"process_ready"`
}

// NodeBuildInfo is compile/runtime identity for the node binary.
type NodeBuildInfo struct {
	Version   string `json:"version"`
	GitCommit string `json:"git_commit,omitempty"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

// NodeProtocols lists production protocol ids.
type NodeProtocols struct {
	Control string `json:"control"`
	Round   string `json:"round"`
}

// NodeEngine is one compiled-in engine capability.
type NodeEngine struct {
	ID            string `json:"id"`
	EngineVersion string `json:"engine_version"`
}

// NodeResources is process self-report.
type NodeResources struct {
	Goroutines    int      `json:"goroutines"`
	MemAllocBytes uint64   `json:"mem_alloc_bytes"`
	MemSysBytes   uint64   `json:"mem_sys_bytes"`
	CPUPercent    *float64 `json:"cpu_percent,omitempty"`
}

// NodeLoad is coarse in-process load without wallet/share enumeration.
type NodeLoad struct {
	InFlightAttempts int  `json:"in_flight_attempts"`
	StoreIsolated    bool `json:"store_isolated"`
}

// FetchNodeInfo dials addr on the control protocol with action=node_info.
// It does not call Sign/DKG Coordinate paths. Tenant/environment are required
// for node-side coordinator authorization.
func FetchNodeInfo(ctx context.Context, h host.Host, addr, tenant, environment string) (NodeInfo, error) {
	addr = strings.TrimSpace(addr)
	tenant = strings.TrimSpace(tenant)
	environment = strings.TrimSpace(environment)
	if addr == "" {
		return NodeInfo{}, fmt.Errorf("nodewire: FetchNodeInfo requires addr")
	}
	if err := ctx.Err(); err != nil {
		return NodeInfo{}, err
	}
	resp, err := callFn(ctx, h, addr, Request{
		Action:      ActionNodeInfo,
		Tenant:      tenant,
		Environment: environment,
	})
	if err != nil {
		return NodeInfo{}, err
	}
	if resp.NodeInfo == nil {
		return NodeInfo{}, fmt.Errorf("nodewire: node_info response missing body")
	}
	return *resp.NodeInfo, nil
}
