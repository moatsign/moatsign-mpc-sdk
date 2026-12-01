package chainplan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/btc"
)

type btcAdapter struct{}

func (btcAdapter) Name() string       { return "btc" }
func (btcAdapter) Profiles() []string { return []string{"btc", "bitcoin"} }
func (btcAdapter) Algorithm() string  { return AlgorithmECDSA }
func (btcAdapter) Scheme() string     { return SchemeSecp256k1 }
func (btcAdapter) Recognize(body []byte) bool {
	var plan btc.TransferPlan
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
		return false
	}
	return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
}
func (btcAdapter) Prepare(body []byte) ([]Input, error) {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	prepared, err := btc.Prepare(plan)
	if err != nil {
		return nil, err
	}
	return mapBTCInputs(prepared.Inputs), nil
}
func (btcAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	return btc.Assemble(plan, toBTCSigs(sigs))
}
func (btcAdapter) VerifySigned(raw, body []byte) error {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return btc.VerifySigned(raw, plan)
}
func (btcAdapter) Address(pub []byte, network string) (string, error) {
	return btc.P2WPKHAddressFromUncompressed(pub, network)
}
func (btcAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return err
	}
	return matchUTXONetwork("btc", hostNetwork, plan.Network)
}
func (btcAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	var plan btc.TransferPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, err
	}
	if len(plan.Inputs) == 0 {
		return nil, fmt.Errorf("btc: no inputs for occupancy")
	}
	net := strings.TrimSpace(plan.Network)
	out := make([]Occupancy, 0, len(plan.Inputs))
	seen := map[string]struct{}{}
	for i, in := range plan.Inputs {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("btc: input %d missing txid", i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("btc: duplicate outpoint %s", id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: OccupancyBTCOutpoint, Network: net, Identity: id})
	}
	return out, nil
}
func (btcAdapter) AddressesEqual(a, b, _ string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(a, b)
}
