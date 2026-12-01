package chainplan

import (
	"fmt"
	"strings"
)

// utxoOutpoint is a spendable previous output referenced by a UTXO-style plan.
type utxoOutpoint struct {
	TxID string
	Vout uint32
}

// utxoSpendAdapter is the shared Adapter skeleton for btc/ltc/dash/doge/bch-style families.
// Family packages differ only via the injected hooks; address equality may be folded or exact.
type utxoSpendAdapter struct {
	name          string
	profiles      []string
	bindFamily    string
	occupancyKind string
	foldAddresses bool

	recognizeOK func(body []byte) bool
	prepare     func(body []byte) ([]Input, error)
	assemble    func(body []byte, sigs []Signature) ([]byte, error)
	verify      func(raw, body []byte) error
	address     func(pub []byte, network string) (string, error)
	planNetwork func(body []byte) (string, error)
	outpoints   func(body []byte) (network string, ops []utxoOutpoint, err error)
}

func (a utxoSpendAdapter) Name() string       { return a.name }
func (a utxoSpendAdapter) Profiles() []string { return append([]string(nil), a.profiles...) }
func (a utxoSpendAdapter) Algorithm() string  { return AlgorithmECDSA }
func (a utxoSpendAdapter) Scheme() string     { return SchemeSecp256k1 }

func (a utxoSpendAdapter) Recognize(body []byte) bool {
	if a.recognizeOK == nil {
		return false
	}
	return a.recognizeOK(body)
}

func (a utxoSpendAdapter) Prepare(body []byte) ([]Input, error) {
	return a.prepare(body)
}

func (a utxoSpendAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	return a.assemble(body, sigs)
}

func (a utxoSpendAdapter) VerifySigned(raw, body []byte) error {
	return a.verify(raw, body)
}

func (a utxoSpendAdapter) Address(pub []byte, network string) (string, error) {
	return a.address(pub, network)
}

func (a utxoSpendAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	net, err := a.planNetwork(body)
	if err != nil {
		return err
	}
	return matchUTXONetwork(a.bindFamily, hostNetwork, net)
}

func (a utxoSpendAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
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

func (a utxoSpendAdapter) AddressesEqual(x, y, _ string) bool {
	x, y = strings.TrimSpace(x), strings.TrimSpace(y)
	if x == "" || y == "" {
		return false
	}
	if a.foldAddresses {
		return strings.EqualFold(x, y)
	}
	return x == y
}
