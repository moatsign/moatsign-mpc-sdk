// Catalog slot 04 — transferfacts.Parse smoke (FACTS-0 closed set).
//
// Before Host Accept / SigningPolicy, parse frozen plan JSON into stable
// TransferFacts (amount, token, memo/tag, …). Facts carry no shares and do not
// authorize signing by themselves.
//
// Covered here: EVM native/erc20, Solana SPL, TRON TRC-20, XRPL DestinationTag.
package main

import (
	"encoding/json"
	"fmt"

	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
)

func runParseSmoke() error {
	cases := []struct {
		name string
		plan map[string]any
		want string
	}{
		{
			name: "evm_native",
			plan: map[string]any{
				"chainId": "31337", "from": "0xaaaa", "to": "0xbbbb",
				"value": "1000", "gas": 21000, "kind": "eip1559", "planKind": "native",
				"maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
			},
			want: transferfacts.OpNativeTransfer,
		},
		{
			// facts.To becomes recipient; Token is the contract address.
			name: "evm_erc20",
			plan: map[string]any{
				"chainId": "1", "from": "0xaaaa", "to": "0xtoken",
				"value": "42", "gas": 80000, "kind": "eip1559", "planKind": "erc20-transfer",
				"token": "0xtoken", "recipient": "0xcccc",
				"maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
			},
			want: transferfacts.OpERC20Transfer,
		},
		{
			name: "solana_spl_transfer",
			plan: map[string]any{
				"network": "localnet", "planKind": "spl_transfer",
				"feePayerPubKey": "FeePayer1111111111111111111111111111111",
				"sourceAta": "SrcATA111111111111111111111111111111111",
				"destinationAta": "DstATA111111111111111111111111111111111",
				"destinationOwner": "Owner111111111111111111111111111111111",
				"mint": "Mint11111111111111111111111111111111111",
				"amount": 7, "recentBlockhash": "11111111111111111111111111111111",
			},
			want: transferfacts.OpSPLTransfer,
		},
		{
			name: "tron_trc20",
			plan: map[string]any{
				"network": "nile", "planKind": "trc20_transfer",
				"ownerAddress": "TOwner", "toAddress": "TTo",
				"contractAddress": "TContract", "amountSun": "99",
				"feeLimitSun": "1", "refBlockBytes": "00", "refBlockNum": "1",
				"refBlockHash": "1122334455667788", "expirationMS": "1",
			},
			want: transferfacts.OpTRC20Transfer,
		},
		{
			// Non-zero destinationTag → HasMemoOrTag=true (shared_memo style).
			name: "xrpl_tag",
			plan: map[string]any{
				"network": "standalone", "account": "rAcct", "destination": "rDest",
				"amountDrops": 1000000, "feeDrops": 12, "destinationTag": 42,
			},
			want: transferfacts.OpNativeTransfer,
		},
	}

	for _, tc := range cases {
		body, err := json.Marshal(tc.plan)
		if err != nil {
			return err
		}
		f, err := transferfacts.Parse(body)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
		if f.Operation != tc.want {
			return fmt.Errorf("%s: operation=%q want %q", tc.name, f.Operation, tc.want)
		}
		out, _ := json.MarshalIndent(f, "", "  ")
		fmt.Printf("PASS %s\n%s\n", tc.name, out)
	}
	return nil
}
