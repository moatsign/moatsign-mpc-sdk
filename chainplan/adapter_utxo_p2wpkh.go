package chainplan

import (
	"fmt"
	"strings"
)

// utxoOutpoint is a spendable previous output referenced by a P2WPKH-style plan.
type utxoOutpoint struct {
	TxID string
	Vout uint32
}

// p2wpkhUTXOAdapter is the shared Adapter skeleton for btc/ltc-style P2WPKH families.
// Family packages differ only via the injected hooks; behavior stays per-family.
type p2wpkhUTXOAdapter struct {
	name          string
	profiles      []string
	bindFamily    string
	occupancyKind string

	recognizeOK func(body []byte) bool
	prepare     func(body []byte) ([]Input, error)
	assemble    func(body []byte, sigs []Signature) ([]byte, error)
	verify      func(raw, body []byte) error
	address     func(pub []byte, network string) (string, error)
	planNetwork func(body []byte) (string, error)
	outpoints   func(body []byte) (network string, ops []utxoOutpoint, err error)
}

func (a p2wpkhUTXOAdapter) Name() string       { return a.name }
func (a p2wpkhUTXOAdapter) Profiles() []string { return append([]string(nil), a.profiles...) }
func (a p2wpkhUTXOAdapter) Algorithm() string  { return AlgorithmECDSA }
func (a p2wpkhUTXOAdapter) Scheme() string     { return SchemeSecp256k1 }

func (a p2wpkhUTXOAdapter) Recognize(body []byte) bool {
	if a.recognizeOK == nil {
		return false
	}
	return a.recognizeOK(body)
}

func (a p2wpkhUTXOAdapter) Prepare(body []byte) ([]Input, error) {
	return a.prepare(body)
}

func (a p2wpkhUTXOAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	return a.assemble(body, sigs)
}

func (a p2wpkhUTXOAdapter) VerifySigned(raw, body []byte) error {
	return a.verify(raw, body)
}

func (a p2wpkhUTXOAdapter) Address(pub []byte, network string) (string, error) {
	return a.address(pub, network)
}

func (a p2wpkhUTXOAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	net, err := a.planNetwork(body)
	if err != nil {
		return err
	}
	return matchUTXONetwork(a.bindFamily, hostNetwork, net)
}

func (a p2wpkhUTXOAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	net, ops, err := a.outpoints(body)
	if err != nil {
		return nil, err
	}
	if len(ops) == 0 {
		return nil, fmt.Errorf("%s: no inputs for occupancy", a.name)
	}
	net = strings.TrimSpace(net)
	out := make([]Occupancy, 0, len(ops))
	seen := map[string]struct{}{}
	for i, in := range ops {
		id := outpointIdentity(in.TxID, in.Vout)
		if strings.TrimSpace(in.TxID) == "" {
			return nil, fmt.Errorf("%s: input %d missing txid", a.name, i)
		}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("%s: duplicate outpoint %s", a.name, id)
		}
		seen[id] = struct{}{}
		out = append(out, Occupancy{Kind: a.occupancyKind, Network: net, Identity: id})
	}
	return out, nil
}

func (a p2wpkhUTXOAdapter) AddressesEqual(x, y, _ string) bool {
	x, y = strings.TrimSpace(x), strings.TrimSpace(y)
	if x == "" || y == "" {
		return false
	}
	return strings.EqualFold(x, y)
}
