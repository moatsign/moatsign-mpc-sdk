package p2p

import (
	"context"
	"fmt"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
)

// NewHost creates a libp2p host with the given identity, listening on the
// provided multiaddrs (for example "/ip4/127.0.0.1/tcp/0").
func NewHost(ctx context.Context, priv crypto.PrivKey, listenAddrs ...string) (host.Host, error) {
	if priv == nil {
		return nil, fmt.Errorf("p2p: private key required")
	}
	if len(listenAddrs) == 0 {
		return nil, fmt.Errorf("p2p: at least one listen multiaddr required")
	}
	mas := make([]multiaddr.Multiaddr, 0, len(listenAddrs))
	for _, addr := range listenAddrs {
		ma, err := multiaddr.NewMultiaddr(addr)
		if err != nil {
			return nil, fmt.Errorf("p2p: listen multiaddr %q: %w", addr, err)
		}
		mas = append(mas, ma)
	}
	h, err := libp2p.New(
		libp2p.Identity(priv),
		libp2p.ListenAddrs(mas...),
		libp2p.DisableRelay(),
	)
	if err != nil {
		return nil, fmt.Errorf("p2p: new host: %w", err)
	}
	_ = ctx
	return h, nil
}

// NewHostWithRelayClient listens on the given multiaddrs and also enables the
// circuit-relay v2 client transport so the host can dial /p2p-circuit peers
// (mixed routing: LAN listen + relay dial).
func NewHostWithRelayClient(ctx context.Context, priv crypto.PrivKey, listenAddrs ...string) (host.Host, error) {
	if priv == nil {
		return nil, fmt.Errorf("p2p: private key required")
	}
	if len(listenAddrs) == 0 {
		return nil, fmt.Errorf("p2p: at least one listen multiaddr required")
	}
	mas := make([]multiaddr.Multiaddr, 0, len(listenAddrs))
	for _, addr := range listenAddrs {
		ma, err := multiaddr.NewMultiaddr(addr)
		if err != nil {
			return nil, fmt.Errorf("p2p: listen multiaddr %q: %w", addr, err)
		}
		mas = append(mas, ma)
	}
	h, err := libp2p.New(
		libp2p.Identity(priv),
		libp2p.ListenAddrs(mas...),
		libp2p.EnableRelay(),
	)
	if err != nil {
		return nil, fmt.Errorf("p2p: new host with relay client: %w", err)
	}
	_ = ctx
	return h, nil
}

// NewForcedRelayHost builds a private host that has no listen addrs and can only
// be reached (and can only dial peers) via circuit-relay v2 reservations.
func NewForcedRelayHost(priv crypto.PrivKey) (host.Host, error) {
	if priv == nil {
		return nil, fmt.Errorf("p2p: private key required")
	}
	h, err := libp2p.New(
		libp2p.Identity(priv),
		libp2p.NoListenAddrs,
		libp2p.EnableRelay(),
		libp2p.ForceReachabilityPrivate(),
	)
	if err != nil {
		return nil, fmt.Errorf("p2p: forced-relay host: %w", err)
	}
	return h, nil
}

// NewRelayServiceHost builds a public listen host suitable for circuit-relay v2
// service attachment (DisableRelay client role; caller runs relayv2.New).
func NewRelayServiceHost(priv crypto.PrivKey, listenAddrs ...string) (host.Host, error) {
	if priv == nil {
		return nil, fmt.Errorf("p2p: private key required")
	}
	if len(listenAddrs) == 0 {
		return nil, fmt.Errorf("p2p: at least one listen multiaddr required")
	}
	mas := make([]multiaddr.Multiaddr, 0, len(listenAddrs))
	for _, addr := range listenAddrs {
		ma, err := multiaddr.NewMultiaddr(addr)
		if err != nil {
			return nil, fmt.Errorf("p2p: listen multiaddr %q: %w", addr, err)
		}
		mas = append(mas, ma)
	}
	h, err := libp2p.New(
		libp2p.Identity(priv),
		libp2p.ListenAddrs(mas...),
		libp2p.DisableRelay(),
		libp2p.ForceReachabilityPublic(),
	)
	if err != nil {
		return nil, fmt.Errorf("p2p: relay service host: %w", err)
	}
	return h, nil
}

// ConnectAndOpenStream dials the remote peer (authenticated Noise/TLS via
// libp2p) and opens a stream negotiated with ProtocolID.
func ConnectAndOpenStream(ctx context.Context, h host.Host, info peer.AddrInfo) (network.Stream, error) {
	if h == nil {
		return nil, fmt.Errorf("p2p: host required")
	}
	if info.ID == "" {
		return nil, fmt.Errorf("p2p: peer id required")
	}
	if err := h.Connect(ctx, info); err != nil {
		return nil, fmt.Errorf("p2p: connect %s: %w", info.ID, err)
	}
	s, err := h.NewStream(ctx, info.ID, ProtocolID)
	if err != nil {
		return nil, fmt.Errorf("p2p: open stream to %s: %w", info.ID, err)
	}
	return s, nil
}

// SetHandler registers a ProtocolID stream handler on h.
func SetHandler(h host.Host, handler network.StreamHandler) {
	h.SetStreamHandler(ProtocolID, handler)
}

// AddrInfoFromHost returns a dialable AddrInfo for the local host using its
// first non-unspecified listen address when available.
func AddrInfoFromHost(h host.Host) peer.AddrInfo {
	return peer.AddrInfo{
		ID:    h.ID(),
		Addrs: h.Addrs(),
	}
}
