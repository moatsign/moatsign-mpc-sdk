package p2p

import "github.com/libp2p/go-libp2p/core/protocol"

// ProtocolID is the libp2p stream protocol for protocol.*Frame smoke traffic
// on the Host client. Production Host↔node prepare/start uses
// nodewire.ControlProtocol (/moatsign/attempt/1). Member rounds
// (/moatsign/round/1) are implemented in the 07 node repository.
// Authoritative contract: 07 docs/wire.
const ProtocolID protocol.ID = "/moatsign/mpc/1.0.0"
