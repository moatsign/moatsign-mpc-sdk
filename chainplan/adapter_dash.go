package chainplan

import (
	"encoding/json"

	"github.com/moatsign/moatsign-mpc-sdk/dash"
)

func newDashAdapter() Adapter {
	return utxoSpendAdapter{
		name: "dash", profiles: []string{"dash"}, bindFamily: "dash",
		occupancyKind: OccupancyDashOutpoint, foldAddresses: false,
		recognizeOK: func(body []byte) bool {
			var plan dash.TransferPlan
			if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
				return false
			}
			return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
		},
		prepare: func(body []byte) ([]Input, error) {
			var plan dash.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return nil, err
			}
			prepared, err := dash.Prepare(plan)
			if err != nil {
				return nil, err
			}
			return mapDashInputs(prepared.Inputs), nil
		},
		assemble: func(body []byte, sigs []Signature) ([]byte, error) {
			var plan dash.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return nil, err
			}
			return dash.Assemble(plan, toDashSigs(sigs))
		},
		verify: func(raw, body []byte) error {
			var plan dash.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return err
			}
			return dash.VerifySigned(raw, plan)
		},
		address: dash.P2PKHAddressFromUncompressed,
		planNetwork: func(body []byte) (string, error) {
			var plan dash.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return "", err
			}
			return plan.Network, nil
		},
		outpoints: func(body []byte) (string, []utxoOutpoint, error) {
			var plan dash.TransferPlan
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
