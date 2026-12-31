// Copyright (c) 2018 XDPoSChain
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package randomize

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts/abi/bind"
	"github.com/XinFinOrg/XDPoSChain/accounts/abi/bind/backends"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/contracts"
	randomizecontract "github.com/XinFinOrg/XDPoSChain/contracts/randomize/contract"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

var (
	epocNumber = int64(12)
	key, _     = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	addr       = crypto.PubkeyToAddress(key.PublicKey)
	byte0      = make([][32]byte, epocNumber)
	acc1Key, _ = crypto.HexToECDSA("8a1f9a8f95be41cd7ccb6168179afb4504aefe388d1e14474d32c45c72ce7b7a")
	acc1Addr   = crypto.PubkeyToAddress(acc1Key.PublicKey)
)

// TestRandomize tests randomize.
func TestRandomize(t *testing.T) {
	contractBackend := backends.NewXDCSimulatedBackend(types.GenesisAlloc{addr: {Balance: big.NewInt(0).Mul(big.NewInt(1e18), big.NewInt(1000))}}, 10000000, params.TestXDPoSMockChainConfig)
	transactOpts, err := bind.NewKeyedTransactorWithChainID(key, params.TestXDPoSMockChainConfig.ChainID)
	if err != nil {
		t.Fatalf("can't create transactor: %v", err)
	}
	transactOpts.GasLimit = 1000000

	randomizeAddress, randomize, err := DeployRandomize(transactOpts, contractBackend)
	t.Log("contract address", randomizeAddress.String())
	if err != nil {
		t.Fatalf("can't deploy root registry: %v", err)
	}
	contractBackend.Commit()

	d := time.Now().Add(1000 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
	code, _ := contractBackend.CodeAt(ctx, randomizeAddress, nil)
	t.Log("contract code", hexutil.Encode(code))
	f := func(key, val common.Hash) bool {
		t.Log(key.Hex(), val.Hex())
		return true
	}
	contractBackend.ForEachStorageAt(ctx, randomizeAddress, nil, f)
	s, err := randomize.SetSecret(byte0)
	if err != nil {
		t.Fatalf("can't set secret: %v", err)
	}
	t.Log("tx data", s)
	contractBackend.Commit()
}

// TestSendTxRandomizeSecretAndOpening tests send tx randomize secret and opening.
func TestSendTxRandomizeSecretAndOpening(t *testing.T) {
	genesis := types.GenesisAlloc{acc1Addr: {Balance: big.NewInt(1000000000000)}}
	// Keep this test on a legacy tx path. NewSimulatedBackend now uses
	// AllEthashProtocolChanges with post-London forks enabled, which switches
	// contract deployment to dynamic-fee txs and breaks this legacy-signer flow.
	legacyConfig := *params.AllEthashProtocolChanges
	futureForkBlock := big.NewInt(1_000_000_000)
	legacyConfig.EIP1559Block = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPBaseFeeBurnBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.CancunBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.PragueBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.OsakaBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.AmsterdamBlock = new(big.Int).Set(futureForkBlock)
	backend := backends.NewXDCSimulatedBackend(genesis, 42000000, &legacyConfig)
	backend.Commit()
	signer := types.HomesteadSigner{}
	ctx := context.Background()

	transactOpts, err := bind.NewKeyedTransactorWithChainID(acc1Key, legacyConfig.ChainID)
	if err != nil {
		t.Fatalf("can't create transactor: %v", err)
	}
	transactOpts.GasLimit = 4200000
	epocNumber := uint64(900)
	randomizeAddr, randomizeContract, err := DeployRandomize(transactOpts, backend)
	if err != nil {
		t.Fatalf("Can't deploy randomize SC: %v", err)
	}
	backend.Commit()

	randomizeKeyValue := contracts.RandStringByte(32)

	for i := 1; i <= 900; i++ {
		nonce := uint64(i)
		switch i {
		case 800:
			tx, err := contracts.BuildTxSecretRandomize(nonce, randomizeAddr, epocNumber, randomizeKeyValue)
			if err != nil {
				t.Fatalf("Can't create tx randomize secret: %v", err)
			}
			tx, err = types.SignTx(tx, signer, acc1Key)
			if err != nil {
				t.Fatalf("Can't sign tx randomize secret: %v", err)
			}
			err = backend.SendTransaction(ctx, tx)
			if err != nil {
				t.Fatalf("Can't send tx for create randomize secret: %v", err)
			}
		case 850:
			// Set opening.
			tx, err := contracts.BuildTxOpeningRandomize(nonce, randomizeAddr, randomizeKeyValue)
			if err != nil {
				t.Fatalf("Can't create tx randomize opening: %v", err)
			}
			tx, err = types.SignTx(tx, signer, acc1Key)
			if err != nil {
				t.Fatalf("Can't sign tx randomize opening: %v", err)
			}
			err = backend.SendTransaction(ctx, tx)
			if err != nil {
				t.Fatalf("Can't send tx for create randomize opening: %v", err)
			}

		case 900:
			// Get randomize secret from SC.
			secrets, err := randomizeContract.GetSecret(acc1Addr)
			if err != nil {
				t.Error("Fail get secrets from randomize", err)
			}
			if len(secrets) <= 0 {
				t.Error("Empty get secrets from SC", err)
			}
			// Decrypt randomize from SC.
			opening, err := randomizeContract.GetOpening(acc1Addr)
			if err != nil {
				t.Fatalf("Can't get secret from SC: %v", err)
			}
			randomize, err := contracts.DecryptRandomizeFromSecretsAndOpening(secrets, opening)
			t.Log("randomize", randomize)
			if err != nil {
				t.Error("Can't decrypt secret and opening", err)
			}
		default:
			tx, err := types.SignTx(types.NewTransaction(nonce, common.Address{}, new(big.Int), 21000, new(big.Int), nil), signer, acc1Key)
			if err != nil {
				t.Fatalf("Can't sign tx randomize: %v", err)
			}
			err = backend.SendTransaction(ctx, tx)
			if err != nil {
				t.Fatalf("Can't send tx for create randomize: %v", err)
			}
		}
		backend.Commit()
	}
}

// TestBuildTxSecretRandomizeAmsterdam executes the production randomize
// secret transaction under Amsterdam: EIP-8037 charges 97,920 state gas per
// new storage slot and the first setSecret writes two (array length and
// element), so the 2018-era 200,000 gas limit is no longer enough.
func TestBuildTxSecretRandomizeAmsterdam(t *testing.T) {
	config := params.TestXDPoSMockChainConfig.Clone()
	config.AmsterdamBlock = big.NewInt(0)

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("can't open state: %v", err)
	}
	sender := acc1Addr
	statedb.SetBalance(sender, new(big.Int).Mul(big.NewInt(1e18), big.NewInt(1000)), tracing.BalanceChangeUnspecified)

	var (
		block  = big.NewInt(800) // setSecret only accepts 800 <= number%900 < 850
		author = common.Address{}
		header = &types.Header{Number: block, Difficulty: new(big.Int), GasLimit: 30_000_000, BaseFee: new(big.Int)}
	)
	newEVM := func() *vm.EVM {
		return vm.NewEVM(core.NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})
	}
	// Deploy the randomize contract: EIP-8037 also charges state gas for the
	// 822 bytes of deployed code.
	bin := hexutil.MustDecode(randomizecontract.XDCRandomizeMetaData.Bin)
	createMsg := &core.Message{
		From: sender, Nonce: 0, Value: new(big.Int), GasLimit: 20_000_000,
		GasPrice: new(big.Int), GasFeeCap: new(big.Int), GasTipCap: new(big.Int),
		Data: bin,
	}
	createMsg.SkipNonceCheck().SkipEOACheck().SkipGasLimitCapCheck()
	res, err := core.ApplyMessage(newEVM(), createMsg, core.NewGasPool(createMsg.GasLimit), author)
	if err != nil || res.Err != nil {
		t.Fatalf("deploy failed: err=%v vmerr=%v", err, res.Err)
	}
	randomizeAddr := crypto.CreateAddress(sender, 0)
	if len(statedb.GetCode(randomizeAddr)) == 0 {
		t.Fatalf("no code deployed at %s", randomizeAddr.Hex())
	}
	tx, err := contracts.BuildTxSecretRandomize(1, randomizeAddr, 12, contracts.RandStringByte(32))
	if err != nil {
		t.Fatalf("can't build randomize secret tx: %v", err)
	}
	msg := &core.Message{
		From: sender, To: &randomizeAddr, Nonce: 1, Value: new(big.Int), GasLimit: tx.Gas(),
		GasPrice: new(big.Int), GasFeeCap: new(big.Int), GasTipCap: new(big.Int),
		Data: tx.Data(),
	}
	msg.SkipNonceCheck().SkipEOACheck().SkipGasLimitCapCheck()
	res, err = core.ApplyMessage(newEVM(), msg, core.NewGasPool(msg.GasLimit), author)
	if err != nil {
		t.Fatalf("apply setSecret: %v", err)
	}
	if res.Err != nil {
		t.Fatalf("setSecret failed under Amsterdam: %v", res.Err)
	}
	if res.UsedGas <= 200_000 {
		t.Fatalf("setSecret used %d gas, want more than the old 200,000 limit", res.UsedGas)
	}
}
