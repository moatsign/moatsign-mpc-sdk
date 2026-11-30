package stellar

import (
	"fmt"
	"math"

	"github.com/stellar/go/amount"
	"github.com/stellar/go/txnbuild"
	"github.com/stellar/go/xdr"
)

func buildPaymentTransaction(plan TransferPlan) (*txnbuild.Transaction, string, error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, "", err
	}
	passphrase, err := NetworkPassphrase(plan.Network)
	if err != nil {
		return nil, "", err
	}
	seq, err := parseNonNegDecimal("sequence", plan.Sequence)
	if err != nil {
		return nil, "", err
	}
	if seq > uint64(math.MaxInt64) {
		return nil, "", fmt.Errorf("stellar: sequence out of int64 range")
	}
	amountStroops, err := parsePositiveDecimal("amountStroops", plan.AmountStroops)
	if err != nil {
		return nil, "", err
	}
	feeStroops, err := parsePositiveDecimal("feeStroops", plan.FeeStroops)
	if err != nil {
		return nil, "", err
	}
	maxTime, err := parsePositiveDecimal("maxTime", plan.MaxTime)
	if err != nil {
		return nil, "", err
	}
	memoID, err := NormalizeMemoID(plan.MemoID)
	if err != nil {
		return nil, "", err
	}
	parsedMemo, err := parseNonNegDecimal("memoId", memoID)
	if err != nil {
		return nil, "", err
	}

	src := txnbuild.NewSimpleAccount(plan.SourceAccount, int64(seq))
	payment := txnbuild.Payment{
		Destination: plan.Destination,
		Amount:      amount.StringFromInt64(int64(amountStroops)),
		Asset:       txnbuild.NativeAsset{},
	}
	tx, err := txnbuild.NewTransaction(
		txnbuild.TransactionParams{
			SourceAccount:        &src,
			IncrementSequenceNum: true,
			Operations:           []txnbuild.Operation{&payment},
			BaseFee:              int64(feeStroops),
			Preconditions: txnbuild.Preconditions{
				TimeBounds: txnbuild.NewTimebounds(0, int64(maxTime)),
			},
			Memo: txnbuild.MemoID(parsedMemo),
		},
	)
	if err != nil {
		return nil, "", fmt.Errorf("stellar: build tx: %w", err)
	}
	return tx, passphrase, nil
}

func decoratedSignature(pub []byte, sig []byte) xdr.DecoratedSignature {
	var hint xdr.SignatureHint
	copy(hint[:], pub[len(pub)-4:])
	return xdr.DecoratedSignature{
		Hint:      hint,
		Signature: xdr.Signature(sig),
	}
}