// Catalog slot 05 — occupancy keys (EVM account, wave 1).
//
// Hosts use OccupancyKeys at Accept time to claim concurrency resources
// (account / outpoint / tagged identity) so two signs cannot unsafe-overlap.
//
// This demo shows the plain EVM account pattern:
//	Lookup("evm").OccupancyKeys(plan) → EncodeOccupancyKeys
//
// Run: go run .
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	a, err := chainplan.Lookup("evm")
	if err != nil {
		return err
	}
	from := "0x1111111111111111111111111111111111111111"
	body, err := json.Marshal(evm.TransferPlan{
		ChainID: "31337", From: from, To: "0x2",
		Gas: 21000, Kind: evm.KindEIP1559, Value: "1",
		MaxFeePerGas: "1", MaxPriorityFeePerGas: "1",
	})
	if err != nil {
		return err
	}

	occs, err := a.OccupancyKeys(body)
	if err != nil {
		return err
	}
	if len(occs) != 1 || occs[0].Kind != chainplan.OccupancyEVMAccount {
		return fmt.Errorf("%+v", occs)
	}
	if !strings.EqualFold(occs[0].Identity, from) {
		return fmt.Errorf("identity %q", occs[0].Identity)
	}

	// Durable BLOB key: kind \x1f network \x1f identity (deduped).
	keys, err := chainplan.EncodeOccupancyKeys(occs)
	if err != nil || len(keys) != 1 {
		return fmt.Errorf("encode: %v %#v", err, keys)
	}
	fmt.Printf("PASS evm.account network=%s identity=%s key=%q\n",
		occs[0].Network, occs[0].Identity, string(keys[0]))
	return nil
}
