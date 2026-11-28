package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ethereum/go-ethereum/common"
	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

func main() {
	work := flag.String("work-dir", "", "durable host state directory")
	routesPath := flag.String("routes", "", "JSON map of member name → multiaddr")
	tenant := flag.String("tenant", "demo", "tenant id")
	env := flag.String("env", "local", "environment")
	mode := flag.String("mode", "full", "full | resume | replay | conflict")
	flag.Parse()
	if *work == "" || *routesPath == "" {
		fmt.Fprintln(os.Stderr, "usage: mincaller -work-dir DIR -routes routes.json [-mode full|resume|replay|conflict]")
		os.Exit(2)
	}
	routesBody, err := os.ReadFile(*routesPath)
	must(err)
	routes := map[string]string{}
	must(json.Unmarshal(routesBody, &routes))
	members := make([]string, 0, len(routes))
	for name := range routes {
		members = append(members, name)
	}
	sort.Strings(members)
	if len(members) < 2 {
		fail("need at least 2 routes")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	idPath := filepath.Join(*work, "host.id")
	host, err := OpenFileHost(*work, *tenant, *env, idPath, routes)
	must(err)
	defer host.Close()

	client, err := mpcsdk.Open(mpcsdk.Config{
		Host: host, TenantID: protocol.TenantID(*tenant), Environment: protocol.Environment(*env),
	})
	must(err)
	defer client.Close()

	const (
		walletID = "w-mincaller"
		dkgOp    = "op-dkg-mincaller"
		signOp   = "op-sign-mincaller"
	)

	switch *mode {
	case "resume":
		res, err := client.GetOperation(ctx, mpcsdk.WaitRequest{OperationID: signOp})
		must(err)
		fmt.Printf("RESUME_OK operation=%s status=%s signedTxLen=%d\n", res.OperationID, res.Status, len(res.SignedTx))
		return
	case "replay", "conflict", "full":
		// continue below
	default:
		fail("unknown mode %q", *mode)
	}

	w, err := client.CreateWallet(ctx, mpcsdk.CreateWalletRequest{
		OperationID: dkgOp, WalletID: walletID, Kind: mpcsdk.WalletKindHDRoot,
		Profile: "evm", Members: members, Threshold: 2,
	})
	must(err)
	fmt.Printf("WALLET_OK wallet=%s pub=%s\n", w.WalletID, hex.EncodeToString(w.PublicKey))

	pub, err := client.GetPublic(ctx, mpcsdk.GetPublicRequest{KeyRef: walletID, Profile: "evm", Network: "anvil"})
	must(err)
	fmt.Printf("PUBLIC_OK address=%s\n", pub.Address)

	derived, err := client.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentKeyRef: walletID, ParentPub: w.PublicKey, ChainCode: w.ChainCode,
		Path: "0/0", Profile: "evm", Network: "anvil",
	})
	must(err)
	fmt.Printf("DERIVE_OK path=%s child=%s addr=%s\n", derived.Path, derived.ChildKeyRef, derived.Address)

	to := common.HexToAddress("0x1111111111111111111111111111111111111111")
	plan := evm.TransferPlan{
		ChainID: "31337", From: derived.Address, To: to.Hex(), Nonce: 0,
		Value: new(big.Int).Mul(big.NewInt(1), big.NewInt(1e15)).String(),
		Gas: 21000, Kind: evm.KindEIP1559, PlanKind: evm.PlanKindNative,
		MaxFeePerGas: "2000000000", MaxPriorityFeePerGas: "1000000000",
		KeyRef: derived.ChildKeyRef, Path: derived.Path,
		ExpectedPubKey: hex.EncodeToString(derived.PublicKey),
	}
	body, err := json.Marshal(plan)
	must(err)

	if *mode == "conflict" {
		// Seed a queued intent, then submit a different plan under the same id.
		handle, err := client.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
			OperationID: signOp, KeyRef: walletID, Network: "anvil", Profile: "evm", Plan: body,
		})
		must(err)
		if handle.Status != "queued" {
			fail("want queued before conflict, got %s", handle.Status)
		}
		bad := plan
		bad.Nonce = 1
		badBody, err := json.Marshal(bad)
		must(err)
		_, err = client.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
			OperationID: signOp, KeyRef: walletID, Network: "anvil", Profile: "evm", Plan: badBody,
		})
		if err == nil {
			fail("expected intent conflict")
		}
		fmt.Printf("CONFLICT_OK err=%v\n", err)
		return
	}

	handle, err := client.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
		OperationID: signOp, KeyRef: walletID, Network: "anvil", Profile: "evm", Plan: body,
	})
	must(err)
	if handle.Status != "queued" {
		fail("Accept must return queued, got %s", handle.Status)
	}
	fmt.Printf("ACCEPT_OK operation=%s status=%s\n", handle.OperationID, handle.Status)

	if *mode == "replay" {
		again, err := client.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
			OperationID: signOp, KeyRef: walletID, Network: "anvil", Profile: "evm", Plan: body,
		})
		must(err)
		if again.Status != "queued" && again.Status != "succeeded" {
			fail("replay status=%s", again.Status)
		}
		fmt.Printf("REPLAY_OK operation=%s status=%s\n", again.OperationID, again.Status)
		return
	}

	must(host.ClaimAndRun(ctx))
	res, err := client.Wait(ctx, mpcsdk.WaitRequest{OperationID: signOp})
	must(err)
	if res.Status != "succeeded" {
		fail("wait status=%s", res.Status)
	}
	got, err := client.GetOperation(ctx, mpcsdk.WaitRequest{OperationID: signOp})
	must(err)
	if got.Status != "succeeded" {
		fail("GetOperation status=%s", got.Status)
	}
	if err := evm.VerifySigned(res.SignedTx, derived.Address); err != nil {
		fail("verify: %v", err)
	}
	fmt.Printf("VERIFY_OK from=%s signedTxLen=%d\n", derived.Address, len(res.SignedTx))
	fmt.Println("FULL_PASS")
}

func must(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
