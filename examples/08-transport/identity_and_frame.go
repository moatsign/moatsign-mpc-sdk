// Catalog slot 08 — Host-client transport helpers.
// Nodes do not import these packages. Contract: 07 docs/wire. Node implementation: 07.
//
// Shows:
//  1) p2p.LoadOrCreateIdentity / LoadIdentity — durable libp2p peer key on disk
//  2) protocol.WriteFrame / ReadFrame — length-prefixed control frames
//
// Protocol ID: /moatsign/mpc/1.0.0
// App callers using a Host usually skip this slot.
//
// Run: go run .
package main

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/moatsign/moatsign-mpc-sdk/p2p"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	dir, err := os.MkdirTemp("", "ex-transport-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "host.key")

	_, id1, err := p2p.LoadOrCreateIdentity(path)
	if err != nil {
		return err
	}
	_, id2, err := p2p.LoadIdentity(path)
	if err != nil {
		return err
	}
	if id1 != id2 {
		return fmt.Errorf("reload peer id %s != %s", id2, id1)
	}

	frame := protocol.PrepareFrame{
		Header: protocol.Header{
			Version:  protocol.ProtocolVersion,
			Type:     protocol.FramePrepare,
			TenantID: "demo",
		},
		Environment:       "local",
		WalletID:          "wallet-1",
		CallerScope:       "example-transport",
		OperationKind:     protocol.OpKindSign,
		OperationID:       "op-1",
		AttemptID:         "attempt-1",
		SessionID:         "session-1",
		Epoch:             1,
		CoordinatorPeerID: "peer",
		Members:           []protocol.NodeID{"mpc-a", "mpc-b"},
		BindingDigestHex:  "00",
	}
	var buf bytes.Buffer
	if err := protocol.WriteFrame(&buf, frame); err != nil {
		return err
	}
	var got protocol.PrepareFrame
	if err := protocol.ReadFrame(&buf, &got); err != nil {
		return err
	}
	if got.Type != protocol.FramePrepare || got.TenantID != "demo" || got.OperationID != "op-1" {
		return fmt.Errorf("%+v", got)
	}
	fmt.Printf("PASS identity=%s frame type=%s protocol=/moatsign/mpc/1.0.0\n", id1, got.Type)
	return nil
}
