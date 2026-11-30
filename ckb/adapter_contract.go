package ckb

import "fmt"

// AdapterCode identifies the CKB adapter.
const AdapterCode = "ckb_v1"

// CursorKindBlockNumber identifies a header-number cursor.
const CursorKindBlockNumber = "block_number"

// AddressEncodingBech32m identifies supported full-address encoding.
const AddressEncodingBech32m = "ckb_bech32m"

// PlanSchemeSecpBlake160 identifies native cell transaction plans.
const PlanSchemeSecpBlake160 = "ckb_secp256k1_blake160_v1"

// TransactionScheme identifies the CKB cell transaction family.
const TransactionScheme = "ckb_cell"

// LocatorKindOutpoint identifies a transaction hash and output index.
const LocatorKindOutpoint = "ckb_outpoint"

// ActualFeeShannon subtracts output capacity from input capacity, rejecting invalid totals.
func ActualFeeShannon(inputCapacity, outputCapacity int64) (int64, error) {
	if inputCapacity < 0 || outputCapacity < 0 || outputCapacity > inputCapacity {
		return 0, fmt.Errorf("ckb: invalid transaction capacities")
	}
	return inputCapacity - outputCapacity, nil
}
