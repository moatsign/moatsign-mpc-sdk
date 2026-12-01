package chainplan

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/cardano"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
)

const OccupancyCardanoOutpoint = "cardano.outpoint"

// cardanoAdapter is CIP-1852 / Icarus Enterprise. Sign/broadcast use cardano_tx_v1.
type cardanoAdapter struct{}

func (cardanoAdapter) Name() string { return "cardano" }
func (cardanoAdapter) Profiles() []string {
	return []string{"cardano", "cardano_icarus", icarus.AddressEncoding}
}
func (cardanoAdapter) Algorithm() string { return AlgorithmCardanoIcarus }
func (cardanoAdapter) Scheme() string    { return SchemeEd25519 }

func (cardanoAdapter) Recognize(body []byte) bool {
	var probe struct {
		Schema        string `json:"schema"`
		SchemaVersion int    `json:"schema_version"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return false
	}
	if probe.Schema != cardano.PlanSchemaName || probe.SchemaVersion != cardano.PlanSchemaVersion {
		return false
	}
	_, err := cardano.UnmarshalPlan(body)
	return err == nil
}

func (cardanoAdapter) Prepare(body []byte) ([]Input, error) {
	plan, err := cardano.UnmarshalPlan(body)
	if err != nil {
		return nil, err
	}
	prep, err := cardano.Prepare(plan)
	if err != nil {
		return nil, err
	}
	return []Input{{
		InputID:        prep.InputID,
		Payload:        prep.BodyHash,
		ExpectedSender: plan.SpendingAddress,
		Path:           prep.Path,
		Scheme:         SchemeEd25519,
		PayloadKind:    PayloadDigest,
	}}, nil
}

func (cardanoAdapter) Assemble(body []byte, sigs []Signature) ([]byte, error) {
	plan, err := cardano.UnmarshalPlan(body)
	if err != nil {
		return nil, err
	}
	if len(sigs) != 1 {
		return nil, fmt.Errorf("cardano: Assemble expects exactly 1 signature, got %d", len(sigs))
	}
	pub, err := decodeHex32(plan.SigningPubKey)
	if err != nil {
		return nil, err
	}
	if len(sigs[0].Sig) != 64 {
		return nil, fmt.Errorf("cardano: signature must be 64 bytes")
	}
	signed, err := cardano.Assemble(plan, pub, sigs[0].Sig)
	if err != nil {
		return nil, err
	}
	return signed.TxCBOR, nil
}

func (cardanoAdapter) VerifySigned(raw, body []byte) error {
	plan, err := cardano.UnmarshalPlan(body)
	if err != nil {
		return err
	}
	return cardano.VerifySigned(raw, plan)
}

func (cardanoAdapter) Address(pub []byte, network string) (string, error) {
	net, err := normalizeCardanoNetwork(network)
	if err != nil {
		return "", err
	}
	return icarus.EnterpriseAddress(pub, net)
}

func (a cardanoAdapter) BindNetwork(hostNetwork, _ string, body []byte) error {
	host, err := normalizeCardanoNetwork(hostNetwork)
	if err != nil {
		return err
	}
	plan, err := cardano.UnmarshalPlan(body)
	if err != nil {
		return err
	}
	netID, err := strconv.ParseUint(strings.TrimSpace(plan.NetworkID), 10, 8)
	if err != nil {
		return fmt.Errorf("cardano: plan network_id: %w", err)
	}
	if uint8(netID) != host.NetworkID {
		return fmt.Errorf("cardano: BindNetwork host=%s (id=%d) != plan network_id=%d", host.Name, host.NetworkID, netID)
	}
	magic, err := strconv.ParseUint(strings.TrimSpace(plan.ProtocolMagic), 10, 64)
	if err != nil {
		return fmt.Errorf("cardano: plan protocol_magic: %w", err)
	}
	if magic != host.ProtocolMagic {
		return fmt.Errorf("cardano: BindNetwork host magic %d != plan %d", host.ProtocolMagic, magic)
	}
	return nil
}

func (cardanoAdapter) OccupancyKeys(body []byte) ([]Occupancy, error) {
	plan, err := cardano.UnmarshalPlan(body)
	if err != nil {
		return nil, err
	}
	netID, _ := strconv.ParseUint(strings.TrimSpace(plan.NetworkID), 10, 8)
	network := "preprod"
	if netID == uint64(icarus.NetworkIDMainnet) {
		network = "mainnet"
	}
	occs := make([]Occupancy, 0, len(plan.Inputs))
	seen := make(map[string]struct{}, len(plan.Inputs))
	for _, in := range plan.Inputs {
		id := strings.ToLower(strings.TrimSpace(in.TxHash)) + ":" + strings.TrimSpace(in.OutputIndex)
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("cardano: duplicate occupancy outpoint %s", id)
		}
		seen[id] = struct{}{}
		occs = append(occs, Occupancy{
			Kind:     OccupancyCardanoOutpoint,
			Network:  network,
			Identity: id,
		})
	}
	if len(occs) == 0 {
		return nil, fmt.Errorf("cardano: empty occupancy")
	}
	return occs, nil
}

func (cardanoAdapter) AddressesEqual(a, b, _ string) bool {
	return strings.TrimSpace(a) != "" && strings.TrimSpace(a) == strings.TrimSpace(b)
}

func normalizeCardanoNetwork(network string) (icarus.Network, error) {
	n := strings.ToLower(strings.TrimSpace(network))
	if n == "" {
		return icarus.Network{}, fmt.Errorf("cardano: host network required")
	}
	switch n {
	case "preprod", "testnet", "test", "addr_test":
		return icarus.Preprod, nil
	case "mainnet", "main", "addr":
		return icarus.Mainnet, nil
	default:
		return icarus.Network{}, fmt.Errorf("cardano: unsupported network %q (want preprod/testnet or mainnet)", network)
	}
}

func decodeHex32(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("cardano: need 32-byte hex")
	}
	return b, nil
}
