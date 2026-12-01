package p2p

import "github.com/libp2p/go-libp2p/core/protocol"

// ProtocolID is the libp2p stream protocol for protocol.*Frame smoke traffic.
// Production Host↔node prepare/start uses nodewire.ControlProtocol
// (/moatsign/attempt/1); member rounds use nodewire.RoundProtocol (/moatsign/round/1).
const ProtocolID protocol.ID = "/moatsign/mpc/1.0.0"
