package chainplan

import (
	"encoding/json"

	"github.com/moatsign/moatsign-mpc-sdk/doge"
)

func newDogeAdapter() Adapter {
	return utxoSpendAdapter{
		name: "doge", profiles: []string{"doge", "dogecoin"}, bindFamily: "doge",
		occupancyKind: OccupancyDogeOutpoint, foldAddresses: false,
		recognizeOK: func(body []byte) bool {
			var plan doge.TransferPlan
			if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
				return false
			}
			return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
		},
		prepare: func(body []byte) ([]Input, error) {
			var plan doge.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return nil, err
			}
			prepared, err := doge.Prepare(plan)
			if err != nil {
				return nil, err
			}
			return mapDogeInputs(prepared.Inputs), nil
		},
		assemble: func(body []byte, sigs []Signature) ([]byte, error) {
			var plan doge.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return nil, err
			}
			return doge.Assemble(plan, toDogeSigs(sigs))
		},
		verify: func(raw, body []byte) error {
			var plan doge.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return err
			}
			return doge.VerifySigned(raw, plan)
		},
		address: doge.P2PKHAddressFromUncompressed,
		planNetwork: func(body []byte) (string, error) {
			var plan doge.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return "", err
			}
			return plan.Network, nil
		},
		outpoints: func(body []byte) (string, []utxoOutpoint, error) {
			var plan doge.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return "", nil, err
			}
			ops := make([]utxoOutpoint, len(plan.Inputs))
			for i, in := range plan.Inputs {
				ops[i] = utxoOutpoint{TxID: in.TxID, Vout: in.Vout}
			}
			return plan.Network, ops, nil
		},
	}
}
