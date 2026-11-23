// Copyright 2015 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package filters

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts/abi"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/filtermaps"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

func makeReceipt(addr common.Address) *types.Receipt {
	receipt := types.NewReceipt(nil, false, 0)
	receipt.Logs = []*types.Log{
		{Address: addr},
	}
	receipt.Bloom = types.CreateBloom(types.Receipts{receipt})
	return receipt
}

func checkFilterMapsCoverage(tb testing.TB, backend *testBackend, history, head uint64) {
	tb.Helper()
	mb := backend.NewMatcherBackend()
	defer mb.Close()
	syncRange, err := mb.SyncLogIndex(context.Background())
	if err != nil {
		tb.Fatal(err)
	}
	coverage := syncRange.IndexedBlocks
	if coverage.IsEmpty() || coverage.First() > head || coverage.Last() != head {
		tb.Fatalf("expected index coverage ending at head %d, got %v", head, coverage)
	}
	if history == 0 {
		if coverage.First() != 0 {
			tb.Fatalf("expected full index coverage from genesis, got %v", coverage)
		}
	} else if coverage.First() == 0 {
		tb.Fatalf("expected partial index coverage inside [0,%d], got %v", head, coverage)
	}
}

func BenchmarkFiltersIndexed(b *testing.B) {
	benchmarkFilters(b, 0, false)
}

func BenchmarkFiltersHalfIndexed(b *testing.B) {
	benchmarkFilters(b, 50000, false)
}

func BenchmarkFiltersUnindexed(b *testing.B) {
	benchmarkFilters(b, 0, true)
}

func benchmarkFilters(b *testing.B, history uint64, noHistory bool) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		key1, _      = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr1        = crypto.PubkeyToAddress(key1.PublicKey)
		addr2        = common.BytesToAddress([]byte("jeff"))
		addr3        = common.BytesToAddress([]byte("ethereum"))
		addr4        = common.BytesToAddress([]byte("random addresses please"))

		gspec = &core.Genesis{
			Alloc:   types.GenesisAlloc{addr1: {Balance: big.NewInt(1000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
	)
	defer db.Close()
	_, chain, receipts := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 100010, func(i int, gen *core.BlockGen) {
		switch i {
		case 2403:
			receipt := makeReceipt(addr1)
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		case 1034:
			receipt := makeReceipt(addr2)
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		case 34:
			receipt := makeReceipt(addr3)
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		case 99999:
			receipt := makeReceipt(addr4)
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		}
	})
	// The test txs are not properly signed, can't simply create a chain
	// and then import blocks. TODO(rjl493456442) try to get rid of the
	// manual database writes.
	gspec.MustCommit(db)

	for i, block := range chain {
		rawdb.WriteBlock(db, block)
		rawdb.WriteCanonicalHash(db, block.Hash(), block.NumberU64())
		rawdb.WriteHeadBlockHash(db, block.Hash())
		rawdb.WriteReceipts(db, block.Hash(), block.NumberU64(), receipts[i])
	}
	backend.startFilterMaps(history, noHistory, func() filtermaps.Params {
		if history > 0 && !noHistory {
			return filtermaps.BenchmarkFilterParams
		}
		return filtermaps.DefaultParams
	}())
	defer backend.stopFilterMaps()
	if !noHistory {
		checkFilterMapsCoverage(b, backend, history, chain[len(chain)-1].NumberU64())
	}

	b.ResetTimer()

	filter := sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), []common.Address{addr1, addr2, addr3, addr4}, nil, 0)

	for i := 0; i < b.N; i++ {
		filter.begin = 0
		logs, _ := filter.Logs(context.Background())
		if len(logs) != 4 {
			b.Fatal("expected 4 logs, got", len(logs))
		}
	}
}

func TestFiltersIndexed(t *testing.T) {
	testFilters(t, 0, false)
}

func TestFiltersHalfIndexed(t *testing.T) {
	testFilters(t, 500, false)
}

func TestFiltersUnindexed(t *testing.T) {
	testFilters(t, 0, true)
}

func testFilters(t *testing.T, history uint64, noHistory bool) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		// Sender account
		key1, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr    = crypto.PubkeyToAddress(key1.PublicKey)
		signer  = types.NewLondonSigner(big.NewInt(1))
		// Logging contract
		contract  = common.Address{0xfe}
		contract2 = common.Address{0xff}
		abiStr    = `[{"inputs":[],"name":"log0","outputs":[],"stateMutability":"nonpayable","type":"function"},{"inputs":[{"internalType":"uint256","name":"t1","type":"uint256"}],"name":"log1","outputs":[],"stateMutability":"nonpayable","type":"function"},{"inputs":[{"internalType":"uint256","name":"t1","type":"uint256"},{"internalType":"uint256","name":"t2","type":"uint256"}],"name":"log2","outputs":[],"stateMutability":"nonpayable","type":"function"},{"inputs":[{"internalType":"uint256","name":"t1","type":"uint256"},{"internalType":"uint256","name":"t2","type":"uint256"},{"internalType":"uint256","name":"t3","type":"uint256"}],"name":"log3","outputs":[],"stateMutability":"nonpayable","type":"function"},{"inputs":[{"internalType":"uint256","name":"t1","type":"uint256"},{"internalType":"uint256","name":"t2","type":"uint256"},{"internalType":"uint256","name":"t3","type":"uint256"},{"internalType":"uint256","name":"t4","type":"uint256"}],"name":"log4","outputs":[],"stateMutability":"nonpayable","type":"function"}]`
		/*
			// SPDX-License-Identifier: GPL-3.0
			pragma solidity >=0.7.0 <0.9.0;

			contract Logger {
				function log0() external {
					assembly {
						log0(0, 0)
					}
				}

				function log1(uint t1) external {
					assembly {
						log1(0, 0, t1)
					}
				}

				function log2(uint t1, uint t2) external {
					assembly {
						log2(0, 0, t1, t2)
					}
				}

				function log3(uint t1, uint t2, uint t3) external {
					assembly {
						log3(0, 0, t1, t2, t3)
					}
				}

				function log4(uint t1, uint t2, uint t3, uint t4) external {
					assembly {
						log4(0, 0, t1, t2, t3, t4)
					}
				}
			}
		*/
		bytecode = common.FromHex("608060405234801561001057600080fd5b50600436106100575760003560e01c80630aa731851461005c5780632a4c08961461006657806378b9a1f314610082578063c670f8641461009e578063c683d6a3146100ba575b600080fd5b6100646100d6565b005b610080600480360381019061007b9190610143565b6100dc565b005b61009c60048036038101906100979190610196565b6100e8565b005b6100b860048036038101906100b391906101d6565b6100f2565b005b6100d460048036038101906100cf9190610203565b6100fa565b005b600080a0565b808284600080a3505050565b8082600080a25050565b80600080a150565b80828486600080a450505050565b600080fd5b6000819050919050565b6101208161010d565b811461012b57600080fd5b50565b60008135905061013d81610117565b92915050565b60008060006060848603121561015c5761015b610108565b5b600061016a8682870161012e565b935050602061017b8682870161012e565b925050604061018c8682870161012e565b9150509250925092565b600080604083850312156101ad576101ac610108565b5b60006101bb8582860161012e565b92505060206101cc8582860161012e565b9150509250929050565b6000602082840312156101ec576101eb610108565b5b60006101fa8482850161012e565b91505092915050565b6000806000806080858703121561021d5761021c610108565b5b600061022b8782880161012e565b945050602061023c8782880161012e565b935050604061024d8782880161012e565b925050606061025e8782880161012e565b9150509295919450925056fea264697066735822122073a4b156f487e59970dc1ef449cc0d51467268f676033a17188edafcee861f9864736f6c63430008110033")

		hash1 = common.BytesToHash([]byte("topic1"))
		hash2 = common.BytesToHash([]byte("topic2"))
		hash3 = common.BytesToHash([]byte("topic3"))
		hash4 = common.BytesToHash([]byte("topic4"))
		hash5 = common.BytesToHash([]byte("topic5"))

		gspec = &core.Genesis{
			Config: params.TestChainConfig,
			Alloc: types.GenesisAlloc{
				addr:      {Balance: big.NewInt(0).Mul(big.NewInt(100), big.NewInt(params.Ether))},
				contract:  {Balance: big.NewInt(0), Code: bytecode},
				contract2: {Balance: big.NewInt(0), Code: bytecode},
			},
			BaseFee: big.NewInt(params.InitialBaseFee),
		}
	)

	// The chain is built with the pre-Cancun forks only, matching the log
	// fixtures used by the expectations below.
	config := *params.TestChainConfig
	config.CancunBlock = nil
	config.PragueBlock = nil
	config.OsakaBlock = nil
	config.AmsterdamBlock = nil
	gspec.Config = &config

	contractABI, err := abi.JSON(strings.NewReader(abiStr))
	if err != nil {
		t.Fatal(err)
	}

	// Hack: GenerateChainWithGenesis creates a new db.
	// Commit the genesis manually and use GenerateChain.
	_, err = gspec.Commit(db)
	if err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 1000, func(i int, gen *core.BlockGen) {
		switch i {
		case 1:
			data, err := contractABI.Pack("log1", hash1.Big())
			if err != nil {
				t.Fatal(err)
			}
			tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
				Nonce:    0,
				GasPrice: gen.BaseFee(),
				Gas:      30000,
				To:       &contract,
				Data:     data,
			}), signer, key1)
			gen.AddTx(tx)
			tx2, _ := types.SignTx(types.NewTx(&types.LegacyTx{
				Nonce:    1,
				GasPrice: gen.BaseFee(),
				Gas:      30000,
				To:       &contract2,
				Data:     data,
			}), signer, key1)
			gen.AddTx(tx2)
		case 2:
			data, err := contractABI.Pack("log2", hash2.Big(), hash1.Big())
			if err != nil {
				t.Fatal(err)
			}
			tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
				Nonce:    2,
				GasPrice: gen.BaseFee(),
				Gas:      30000,
				To:       &contract,
				Data:     data,
			}), signer, key1)
			gen.AddTx(tx)
		case 998:
			data, err := contractABI.Pack("log1", hash3.Big())
			if err != nil {
				t.Fatal(err)
			}
			tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
				Nonce:    3,
				GasPrice: gen.BaseFee(),
				Gas:      30000,
				To:       &contract2,
				Data:     data,
			}), signer, key1)
			gen.AddTx(tx)
		case 999:
			data, err := contractABI.Pack("log1", hash4.Big())
			if err != nil {
				t.Fatal(err)
			}
			tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
				Nonce:    4,
				GasPrice: gen.BaseFee(),
				Gas:      30000,
				To:       &contract,
				Data:     data,
			}), signer, key1)
			gen.AddTx(tx)
		}
	})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	_, err = bc.InsertChain(chain)
	if err != nil {
		t.Fatal(err)
	}

	// Generate pending block
	pchain, preceipts := core.GenerateChain(gspec.Config, chain[len(chain)-1], ethash.NewFaker(), db, 1, func(i int, gen *core.BlockGen) {
		data, err := contractABI.Pack("log1", hash5.Big())
		if err != nil {
			t.Fatal(err)
		}
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    5,
			GasPrice: gen.BaseFee(),
			Gas:      30000,
			To:       &contract,
			Data:     data,
		}), signer, key1)
		gen.AddTx(tx)
	})
	backend.setPending(pchain[0], preceipts[0])

	backend.startFilterMaps(history, noHistory, func() filtermaps.Params {
		if history > 0 && !noHistory {
			return filtermaps.FilterTestParams
		}
		return filtermaps.DefaultParams
	}())
	defer backend.stopFilterMaps()
	if !noHistory {
		checkFilterMapsCoverage(t, backend, history, chain[len(chain)-1].NumberU64())
	}

	for i, tc := range []struct {
		f    *Filter
		want string
		err  string
	}{
		{
			f:    sys.NewBlockFilter(chain[2].Hash(), []common.Address{contract}, nil),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696332","0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x3","transactionHash":"0xac8b8343d69a5c46fef5af7158f42a389bc84093a88e97e184cc4263cf85dc54","transactionIndex":"0x0","blockHash":"0x6dca03904b22bf701dae59c7135dc3e0b578bd4c577d1c111d9d97776090ae09","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), []common.Address{contract}, [][]common.Hash{{hash1, hash2, hash3, hash4}}, 0),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x2","transactionHash":"0x3ebf3c1ea6e0282cfe845f273b2cc7e97f02145e6d0577641cd1a82d532a19c1","transactionIndex":"0x0","blockHash":"0x0f4dea85fc816b6fd5eb4a0ba86eb00cc7d3397785336870bebd27f181a722da","logIndex":"0x0","removed":false},{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696332","0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x3","transactionHash":"0xac8b8343d69a5c46fef5af7158f42a389bc84093a88e97e184cc4263cf85dc54","transactionIndex":"0x0","blockHash":"0x6dca03904b22bf701dae59c7135dc3e0b578bd4c577d1c111d9d97776090ae09","logIndex":"0x0","removed":false},{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696334"],"data":"0x","blockNumber":"0x3e8","transactionHash":"0x21fd39694cbcc8cc5046b3b7d5200101edf9c85218da613a8851eb5e3d195241","transactionIndex":"0x0","blockHash":"0x8a956d79ca6468ff23c97615a4aa24a55bdaff78767ee28d3e2e02ecb407a0de","logIndex":"0x0","removed":false}]`,
		},
		{
			f: sys.NewRangeFilter(900, 999, []common.Address{contract}, [][]common.Hash{{hash3}}, 0),
		},
		{
			f:    sys.NewRangeFilter(990, int64(rpc.LatestBlockNumber), []common.Address{contract2}, [][]common.Hash{{hash3}}, 0),
			want: `[{"address":"0xff00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696333"],"data":"0x","blockNumber":"0x3e7","transactionHash":"0x7c42465b2bd34fb8e87bab0001ab97c47b6d57c65f17efe43e81461fef2f05a4","transactionIndex":"0x0","blockHash":"0x5112c98f7517100552d30734c46356db10494c90bb3bd0af90ef9ace2e692ad2","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(1, 10, []common.Address{contract}, [][]common.Hash{{hash2}, {hash1}}, 0),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696332","0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x3","transactionHash":"0xac8b8343d69a5c46fef5af7158f42a389bc84093a88e97e184cc4263cf85dc54","transactionIndex":"0x0","blockHash":"0x6dca03904b22bf701dae59c7135dc3e0b578bd4c577d1c111d9d97776090ae09","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(1, 10, nil, [][]common.Hash{{hash1, hash2}}, 0),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x2","transactionHash":"0x3ebf3c1ea6e0282cfe845f273b2cc7e97f02145e6d0577641cd1a82d532a19c1","transactionIndex":"0x0","blockHash":"0x0f4dea85fc816b6fd5eb4a0ba86eb00cc7d3397785336870bebd27f181a722da","logIndex":"0x0","removed":false},{"address":"0xff00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x2","transactionHash":"0x55b3a22ae885f9441ff8bd98fbfe54cc1b84799606aca159fac8d7a56551e426","transactionIndex":"0x1","blockHash":"0x0f4dea85fc816b6fd5eb4a0ba86eb00cc7d3397785336870bebd27f181a722da","logIndex":"0x1","removed":false},{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696332","0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x3","transactionHash":"0xac8b8343d69a5c46fef5af7158f42a389bc84093a88e97e184cc4263cf85dc54","transactionIndex":"0x0","blockHash":"0x6dca03904b22bf701dae59c7135dc3e0b578bd4c577d1c111d9d97776090ae09","logIndex":"0x0","removed":false}]`,
		},
		{
			f: sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), nil, [][]common.Hash{{common.BytesToHash([]byte("fail"))}}, 0),
		},
		{
			f: sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), []common.Address{common.BytesToAddress([]byte("failmenow"))}, nil, 0),
		},
		{
			f: sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), nil, [][]common.Hash{{common.BytesToHash([]byte("fail"))}, {hash1}}, 0),
		},
		{
			f:    sys.NewRangeFilter(int64(rpc.LatestBlockNumber), int64(rpc.LatestBlockNumber), nil, nil, 0),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696334"],"data":"0x","blockNumber":"0x3e8","transactionHash":"0x21fd39694cbcc8cc5046b3b7d5200101edf9c85218da613a8851eb5e3d195241","transactionIndex":"0x0","blockHash":"0x8a956d79ca6468ff23c97615a4aa24a55bdaff78767ee28d3e2e02ecb407a0de","logIndex":"0x0","removed":false}]`,
		},
		{
			f:   sys.NewRangeFilter(int64(rpc.PendingBlockNumber), int64(rpc.PendingBlockNumber), nil, nil, 0),
			err: errPendingLogsUnsupported.Error(),
		},
		{
			f:   sys.NewRangeFilter(int64(rpc.LatestBlockNumber), int64(rpc.PendingBlockNumber), nil, nil, 0),
			err: errPendingLogsUnsupported.Error(),
		},
		{
			f:   sys.NewRangeFilter(int64(rpc.PendingBlockNumber), int64(rpc.LatestBlockNumber), nil, nil, 0),
			err: errPendingLogsUnsupported.Error(),
		},
	} {
		logs, err := tc.f.Logs(context.Background())
		if err == nil && tc.err != "" {
			t.Fatalf("test %d, expected error %q, got nil", i, tc.err)
		} else if err != nil && err.Error() != tc.err {
			t.Fatalf("test %d, expected error %q, got %q", i, tc.err, err.Error())
		}
		if tc.want == "" && len(logs) == 0 {
			continue
		}
		have, err := json.Marshal(logs)
		if err != nil {
			t.Fatal(err)
		}
		if string(have) != tc.want {
			t.Fatalf("test %d, have:\n%s\nwant:\n%s", i, have, tc.want)
		}
	}

	t.Run("timeout", func(t *testing.T) {
		f := sys.NewRangeFilter(0, rpc.LatestBlockNumber.Int64(), nil, nil, 0)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Hour))
		defer cancel()
		_, err := f.Logs(ctx)
		if err == nil {
			t.Fatal("expected error")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("timeout without matches", func(t *testing.T) {
		// An address that matches no log keeps the scan off the delivery path,
		// so the cancellation has to be observed while iterating blocks.
		f := sys.NewRangeFilter(0, rpc.LatestBlockNumber.Int64(), []common.Address{{0x01}}, nil, 0)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Hour))
		defer cancel()
		if _, err := f.Logs(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("stops at the first block after cancellation", func(t *testing.T) {
		f := sys.NewRangeFilter(3, rpc.LatestBlockNumber.Int64(), []common.Address{{0x01}}, nil, 0)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Hour))
		defer cancel()
		view := f.newChainView(ctx, f.latestHeader(ctx))
		if view == nil {
			t.Fatal("could not create the chain view")
		}
		before := backend.numberedHeaderCalls.Load()
		if _, _, _, err := f.unindexedLogs(ctx, view, 3, 10); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if calls := backend.numberedHeaderCalls.Load() - before; calls != 0 {
			t.Fatalf("%d block headers were looked up after the request was cancelled", calls)
		}
	})
}

// staleViewMatcherBackend returns a fixed SyncRange and implements the rest of
// the matcher interface with no-ops so syncMatcher can be tested in isolation.
type staleViewMatcherBackend struct {
	syncRange filtermaps.SyncRange
}

func (m *staleViewMatcherBackend) GetParams() *filtermaps.Params { return &filtermaps.DefaultParams }
func (m *staleViewMatcherBackend) GetBlockLvPointer(context.Context, uint64) (uint64, error) {
	return 0, nil
}
func (m *staleViewMatcherBackend) GetFilterMapRows(context.Context, []uint32, uint32, bool) ([]filtermaps.FilterRow, error) {
	return nil, nil
}
func (m *staleViewMatcherBackend) GetLogByLvIndex(context.Context, uint64) (*types.Log, error) {
	return nil, nil
}
func (m *staleViewMatcherBackend) SyncLogIndex(context.Context) (filtermaps.SyncRange, error) {
	return m.syncRange, nil
}
func (m *staleViewMatcherBackend) Close() {}

func TestSyncMatcherHonorsCancelledContext(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	_, sys := newTestFilterSystem(db, Config{})
	defer db.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	session := &searchSession{
		ctx:        ctx,
		filter:     sys.NewRangeFilter(101, 102, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 101,
		lastBlock:  102,
	}
	if err := session.syncMatcher(); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestSyncMatcherDropsUnlinkedRange(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		base         = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		a2           = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("a2")}
		a3           = &types.Header{Number: big.NewInt(3), ParentHash: a2.Hash(), Extra: []byte("a3")}
		b2           = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("b2")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, a2, a3, b2} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
	rawdb.WriteCanonicalHash(db, a3.Hash(), 3)
	rawdb.WriteHeadBlockHash(db, a3.Hash())

	view := filtermaps.NewChainView(backend, 3, a3.Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(2, 3, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 2,
		lastBlock:  3,
		validRanges: []validatedRange{
			{blocks: common.NewRange[uint64](3, 1), startHash: a3.Hash(), endHash: a3.Hash()},
			{blocks: common.NewRange[uint64](2, 1), startHash: b2.Hash(), endHash: b2.Hash()},
		},
	}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if len(session.validRanges) != 1 || session.validRanges[0].blocks.First() != 2 || session.validRanges[0].blocks.Last() != 2 {
		t.Fatalf("expected only lower range to remain, got %+v", session.validRanges)
	}
}

func TestSyncMatcherDropsRangeAboveHead(t *testing.T) {
	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(db, Config{})
		base   = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		b2     = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("b2")}
		a2     = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("a2")}
		a3     = &types.Header{Number: big.NewInt(3), ParentHash: a2.Hash(), Extra: []byte("a3")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, b2, a2, a3} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
	rawdb.WriteCanonicalHash(db, a3.Hash(), 3)
	rawdb.WriteHeadBlockHash(db, b2.Hash())

	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(1, 2, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 1,
		lastBlock:  2,
		validRanges: []validatedRange{{
			blocks:    common.NewRange[uint64](1, 3),
			startHash: base.Hash(),
			endHash:   a3.Hash(),
		}},
	}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if len(session.validRanges) != 0 {
		t.Fatalf("range ending above head was kept: %+v", session.validRanges)
	}
}

func TestSyncMatcherRejectsExplicitEndAboveHead(t *testing.T) {
	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(db, Config{})
		base   = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		head   = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("head")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, head} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, head.Hash(), 2)
	rawdb.WriteHeadBlockHash(db, head.Hash())

	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(1, 3, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 1,
		lastBlock:  3,
	}
	if err := session.syncMatcher(); err == nil || err.Error() != "header for number not found" {
		t.Fatalf("expected header for number not found, got %v", err)
	}
}

type failingIndexMatcherBackend struct {
	staleViewMatcherBackend
	syncCalls    int
	pointerCalls int
}

func (m *failingIndexMatcherBackend) SyncLogIndex(context.Context) (filtermaps.SyncRange, error) {
	m.syncCalls++
	return m.syncRange, nil
}

func (m *failingIndexMatcherBackend) GetBlockLvPointer(context.Context, uint64) (uint64, error) {
	m.pointerCalls++
	return 0, errors.New("index data unavailable")
}

type failingIndexBackend struct {
	*testBackend
	mb filtermaps.MatcherBackend
}

func (b *failingIndexBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	return b.mb
}

func TestFiltersFallBackToUnindexedOnIndexError(t *testing.T) {
	var (
		db     = rawdb.NewMemoryDatabase()
		base   = &types.Header{Number: big.NewInt(0), Extra: []byte("base")}
		block1 = &types.Header{Number: big.NewInt(1), ParentHash: base.Hash(), Extra: []byte("one")}
		head   = &types.Header{Number: big.NewInt(2), ParentHash: block1.Hash(), Extra: []byte("head")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, block1, head} {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, head.Hash())

	backend := &testBackend{db: db}
	view := filtermaps.NewChainView(backend, 2, head.Hash())
	if view == nil {
		t.Fatal("could not create the chain view")
	}
	mb := &failingIndexMatcherBackend{
		staleViewMatcherBackend: staleViewMatcherBackend{syncRange: filtermaps.SyncRange{
			IndexedView:   view,
			IndexedBlocks: common.NewRange[uint64](0, 3),
			ValidBlocks:   common.NewRange[uint64](0, 3),
		}},
	}
	wrapper := &failingIndexBackend{testBackend: backend, mb: mb}
	sys := NewFilterSystem(wrapper, Config{})
	filter := sys.NewRangeFilter(0, 2, []common.Address{{0x01}}, nil, 0)
	logs, err := filter.Logs(context.Background())
	if err != nil {
		t.Fatalf("Logs returned error after index fallback: %v", err)
	}
	if len(logs) != 0 {
		t.Fatalf("unexpected logs: %v", logs)
	}
	if mb.pointerCalls == 0 {
		t.Fatal("indexed search was not attempted")
	}
	if mb.syncCalls < 3 {
		t.Fatalf("expected resync and validation after index error, got %d syncs", mb.syncCalls)
	}
}

func TestSearchRejectsStaleIndexView(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		shared       = &types.Header{Number: big.NewInt(9), Extra: []byte("shared")}
		canonical    = &types.Header{Number: big.NewInt(10), ParentHash: shared.Hash()}
		other        = &types.Header{Number: big.NewInt(10), ParentHash: shared.Hash(), Extra: []byte("other")}
	)
	defer db.Close()

	rawdb.WriteHeader(db, shared)
	rawdb.WriteHeader(db, canonical)
	rawdb.WriteHeader(db, other)
	rawdb.WriteCanonicalHash(db, shared.Hash(), 9)
	rawdb.WriteCanonicalHash(db, canonical.Hash(), 10)
	rawdb.WriteHeadBlockHash(db, canonical.Hash())

	view := filtermaps.NewChainView(backend, 10, other.Hash())
	if view == nil {
		t.Fatal("could not create a non-canonical chain view")
	}
	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(0, 10, nil, nil, 0),
		mb:         &staleViewMatcherBackend{syncRange: filtermaps.SyncRange{IndexedView: view, IndexedBlocks: common.NewRange[uint64](0, 11), ValidBlocks: common.NewRange[uint64](0, 11)}},
		firstBlock: 0,
		lastBlock:  10,
	}
	// Seed results from the stale branch so the sync must clear them. The
	// pending scan ends at block 9, which both views share, so only the stale
	// view guard can discard the indexed results.
	session.matchRange = common.NewRange[uint64](0, 11)
	session.matches = []*types.Log{{BlockNumber: 0}}
	session.pending = &pendingScan{blocks: common.NewRange[uint64](0, 10), indexed: true}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if !session.indexViewStale {
		t.Fatal("expected the non-canonical index view to be rejected")
	}
	if len(session.validRanges) != 0 {
		t.Fatalf("pending indexed scan against a stale view was validated: %d ranges", len(session.validRanges))
	}
	if !session.matchRange.IsEmpty() || len(session.matches) != 0 {
		t.Fatalf("matches from a stale view were kept: range=%v logs=%d", session.matchRange, len(session.matches))
	}

	// Once the indexed view is canonical again the index can be used.
	rawdb.WriteCanonicalHash(db, other.Hash(), 10)
	rawdb.WriteHeadBlockHash(db, other.Hash())
	session.matchRange = common.NewRange[uint64](0, 11)
	session.matches = []*types.Log{{BlockNumber: 0}}
	session.validRanges = []validatedRange{{blocks: common.NewRange[uint64](0, 11), endHash: other.Hash()}}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if session.indexViewStale {
		t.Fatal("expected the canonical index view to be accepted")
	}
	if session.matchRange.IsEmpty() || len(session.matches) != 1 {
		t.Fatalf("canonical view discarded valid results: range=%v logs=%d", session.matchRange, len(session.matches))
	}
}

func TestSearchRejectsIndexViewAboveExecutedHead(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		base         = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		a2           = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("a2")}
		a3           = &types.Header{Number: big.NewInt(3), ParentHash: a2.Hash(), Extra: []byte("a3")}
		b2           = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("b2")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, a2, a3, b2} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
	// During a reorg write the canonical mapping at the old anchor height can
	// still name the old branch after the executed head moved to the new one.
	rawdb.WriteCanonicalHash(db, a3.Hash(), 3)
	rawdb.WriteHeadBlockHash(db, b2.Hash())

	view := filtermaps.NewChainView(backend, 3, a3.Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(2, 2, nil, nil, 0),
		mb:         &staleViewMatcherBackend{syncRange: filtermaps.SyncRange{IndexedView: view, IndexedBlocks: common.NewRange[uint64](0, 3), ValidBlocks: common.NewRange[uint64](0, 3)}},
		firstBlock: 2,
		lastBlock:  2,
	}
	session.matchRange = common.NewRange[uint64](2, 1)
	session.matches = []*types.Log{{BlockNumber: 2}}
	session.pending = &pendingScan{blocks: common.NewRange[uint64](2, 1), indexed: true}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if !session.indexViewStale {
		t.Fatal("expected an indexed view above the executed head to be rejected")
	}
	if len(session.validRanges) != 0 {
		t.Fatalf("pending indexed scan was validated: %d ranges", len(session.validRanges))
	}
	if !session.matchRange.IsEmpty() || len(session.matches) != 0 {
		t.Fatalf("indexed results from the stale view were kept: range=%v logs=%d", session.matchRange, len(session.matches))
	}
}

type reorgAfterLatestBackend struct {
	*testBackend
	afterLatest func()
}

func (b *reorgAfterLatestBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	hdr, err := b.testBackend.HeaderByNumber(ctx, blockNr)
	if blockNr == rpc.LatestBlockNumber && b.afterLatest != nil {
		hook := b.afterLatest
		b.afterLatest = nil
		hook()
	}
	return hdr, err
}

func TestSearchRefreshesHeadWhenViewSetupRewound(t *testing.T) {
	var (
		db       = rawdb.NewMemoryDatabase()
		block100 = &types.Header{Number: big.NewInt(100), Extra: []byte("100")}
		block101 = &types.Header{Number: big.NewInt(101), ParentHash: block100.Hash(), Extra: []byte("101")}
	)
	defer db.Close()

	for _, h := range []*types.Header{block100, block101} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, block100.Hash(), 100)
	rawdb.WriteCanonicalHash(db, block101.Hash(), 101)
	rawdb.WriteHeadBlockHash(db, block101.Hash())

	backend := &testBackend{db: db}
	wrapper := &reorgAfterLatestBackend{
		testBackend: backend,
		afterLatest: func() {
			rawdb.DeleteHeader(db, block101.Hash(), 101)
			rawdb.DeleteCanonicalHash(db, 101)
			rawdb.WriteHeadBlockHash(db, block100.Hash())
		},
	}
	sys := NewFilterSystem(wrapper, Config{})
	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(100, 100, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 100,
		lastBlock:  100,
	}
	if err := session.syncMatcher(); err != nil {
		t.Fatalf("syncMatcher failed after head rewind: %v", err)
	}
	if session.chainView == nil || session.chainView.HeadNumber() != 100 {
		t.Fatal("session view was not refreshed to the rewound head")
	}
	if session.searchRange.First() != 100 || session.searchRange.Last() != 100 {
		t.Fatalf("unexpected search range after head refresh: %v", session.searchRange)
	}
}

func TestSearchRejectsReorgDuringViewValidation(t *testing.T) {
	var (
		db   = rawdb.NewMemoryDatabase()
		base = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		a2   = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("a2")}
		a3   = &types.Header{Number: big.NewInt(3), ParentHash: a2.Hash(), Extra: []byte("a3")}
		b2   = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("b2")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, a2, a3, b2} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, a2.Hash(), 2)
	rawdb.WriteCanonicalHash(db, a3.Hash(), 3)
	rawdb.WriteHeadBlockHash(db, a3.Hash())

	backend := &testBackend{db: db}
	view := filtermaps.NewChainView(backend, 3, a3.Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	wrapper := &reorgAfterLatestBackend{testBackend: backend}
	wrapper.afterLatest = func() {
		rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
		rawdb.WriteHeadBlockHash(db, b2.Hash())
	}
	sys := NewFilterSystem(wrapper, Config{})
	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(2, 2, nil, nil, 0),
		mb:         &staleViewMatcherBackend{syncRange: filtermaps.SyncRange{IndexedView: view, IndexedBlocks: common.NewRange[uint64](0, 3), ValidBlocks: common.NewRange[uint64](0, 3)}},
		firstBlock: 2,
		lastBlock:  2,
	}
	session.matchRange = common.NewRange[uint64](2, 1)
	session.matches = []*types.Log{{BlockNumber: 2}}
	session.pending = &pendingScan{blocks: common.NewRange[uint64](2, 1), indexed: true}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if !session.indexViewStale {
		t.Fatal("expected validation across a reorg to reject the indexed view")
	}
	if len(session.validRanges) != 0 {
		t.Fatalf("pending indexed scan was validated across a reorg: %d ranges", len(session.validRanges))
	}
	if !session.matchRange.IsEmpty() || len(session.matches) != 0 {
		t.Fatalf("indexed results validated across a reorg were kept: range=%v logs=%d", session.matchRange, len(session.matches))
	}
}

func TestUnindexedLogsRejectsDeletedViewAnchor(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		base         = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		head         = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("head")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, head} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, head.Hash(), 2)
	rawdb.WriteHeadBlockHash(db, head.Hash())

	view := filtermaps.NewChainView(backend, 2, head.Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	rawdb.DeleteHeader(db, head.Hash(), 2)
	rawdb.DeleteCanonicalHash(db, 2)
	rawdb.WriteHeadBlockHash(db, base.Hash())

	f := sys.NewRangeFilter(1, 1, []common.Address{{0x01}}, nil, 0)
	if _, _, _, err := f.unindexedLogs(context.Background(), view, 1, 1); !errors.Is(err, errChainReorg) {
		t.Fatalf("expected errChainReorg after anchor removal, got %v", err)
	}
}

func TestUnindexedLogsRejectsMixedBranches(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		base         = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		a2           = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("a2")}
		a3           = &types.Header{Number: big.NewInt(3), ParentHash: a2.Hash(), Extra: []byte("a3")}
		b2           = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("b2")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, a2, a3, b2} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
	rawdb.WriteCanonicalHash(db, a3.Hash(), 3)
	rawdb.WriteHeadBlockHash(db, a3.Hash())

	view := filtermaps.NewChainView(backend, 3, a3.Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	f := sys.NewRangeFilter(2, 3, []common.Address{{0x01}}, nil, 0)
	if _, _, _, err := f.unindexedLogs(context.Background(), view, 2, 3); !errors.Is(err, errChainReorg) {
		t.Fatalf("expected errChainReorg, got %v", err)
	}
}

type countingMatcherBackend struct {
	staleViewMatcherBackend
	syncCalls int
}

func (m *countingMatcherBackend) SyncLogIndex(ctx context.Context) (filtermaps.SyncRange, error) {
	m.syncCalls++
	return m.staleViewMatcherBackend.SyncLogIndex(ctx)
}

type reorgTestBackend struct {
	*testBackend
	fixCanonical func()
	fixHash      common.Hash
	mb           *countingMatcherBackend
}

func (b *reorgTestBackend) HeaderByHash(ctx context.Context, hash common.Hash) (*types.Header, error) {
	hdr, err := b.testBackend.HeaderByHash(ctx, hash)
	if hash == b.fixHash && b.fixCanonical != nil {
		fix := b.fixCanonical
		b.fixCanonical = nil
		fix()
	}
	return hdr, err
}

func (b *reorgTestBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	if b.mb == nil {
		b.mb = &countingMatcherBackend{}
	}
	return b.mb
}

func TestRangeLogsRetriesAfterReorg(t *testing.T) {
	var (
		db      = rawdb.NewMemoryDatabase()
		backend = &testBackend{db: db}
		base    = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		a2      = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("a2")}
		a3      = &types.Header{Number: big.NewInt(3), ParentHash: a2.Hash(), Extra: []byte("a3")}
		b2      = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("b2")}
		b3      = &types.Header{Number: big.NewInt(3), ParentHash: b2.Hash(), Extra: []byte("b3")}
	)
	defer db.Close()

	for _, h := range []*types.Header{base, a2, a3, b2, b3} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
	rawdb.WriteCanonicalHash(db, a3.Hash(), 3)
	rawdb.WriteHeadBlockHash(db, a3.Hash())

	wrapper := &reorgTestBackend{testBackend: backend, fixHash: b2.Hash()}
	reorged := false
	wrapper.fixCanonical = func() {
		reorged = true
		rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
		rawdb.WriteCanonicalHash(db, b3.Hash(), 3)
		rawdb.WriteHeadBlockHash(db, b3.Hash())
	}
	sys := NewFilterSystem(wrapper, Config{})
	f := sys.NewRangeFilter(2, 3, []common.Address{{0x01}}, nil, 0)
	logs, err := f.Logs(context.Background())
	if err != nil {
		t.Fatalf("Logs returned error after reorg retry: %v", err)
	}
	if len(logs) != 0 {
		t.Fatalf("unexpected logs: %v", logs)
	}
	if !reorged || wrapper.mb == nil || wrapper.mb.syncCalls != 3 {
		t.Fatalf("mixed-branch scan did not trigger reorg recovery: reorged=%v syncCalls=%d", reorged, wrapper.mb.syncCalls)
	}
}

func TestRangeLogsLatestHeadAdvance(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		gspec        = &core.Genesis{
			Config:  params.TestChainConfig,
			Alloc:   types.GenesisAlloc{},
			BaseFee: big.NewInt(params.InitialBaseFee),
		}
	)
	_, err := gspec.Commit(db)
	if err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 6, func(i int, gen *core.BlockGen) {})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	if _, err := bc.InsertChain(chain[:5]); err != nil {
		t.Fatal(err)
	}
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	f := sys.NewRangeFilter(0, rpc.LatestBlockNumber.Int64(), nil, nil, 0)
	f.rangeLogsTestHook = make(chan rangeLogsTestEvent)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		defer close(done)
		_, err := f.Logs(ctx)
		errCh <- err
	}()
	t.Cleanup(func() {
		cancel()
		for {
			select {
			case _, ok := <-f.rangeLogsTestHook:
				if !ok {
					<-done
					return
				}
			case <-done:
				return
			}
		}
	})
	expEvent := func(exp rangeLogsTestEvent) {
		t.Helper()
		ev := <-f.rangeLogsTestHook
		if ev != exp {
			t.Fatalf("wrong test event received (got %v, expected %v)", ev, exp)
		}
	}
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 0, 0})
	expEvent(rangeLogsTestEvent{rangeLogsTestUnindexed, 0, 5})
	// Advance the head while the scan's validation sync is blocked sending its
	// event; blocks 0..5 remain canonical and must be kept.
	if _, err := bc.InsertChain(chain[5:6]); err != nil {
		t.Fatal(err)
	}
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 0, 5})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 0, 5})
	// Only the newly arrived block may be scanned.
	expEvent(rangeLogsTestEvent{rangeLogsTestUnindexed, 6, 6})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 0, 6})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 0, 6})
	expEvent(rangeLogsTestEvent{rangeLogsTestDone, 0, 0})
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestRangeLogs(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		gspec        = &core.Genesis{
			Config:  params.TestChainConfig,
			Alloc:   types.GenesisAlloc{},
			BaseFee: big.NewInt(params.InitialBaseFee),
		}
	)
	_, err := gspec.Commit(db)
	if err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 1005, func(i int, gen *core.BlockGen) {})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	_, err = bc.InsertChain(chain[:600])
	if err != nil {
		t.Fatal(err)
	}

	backend.startFilterMaps(200, false, filtermaps.RangeTestParams)
	defer backend.stopFilterMaps()

	var (
		testCase, event int
		filter          *Filter
		filterCancel    context.CancelFunc
		filterDone      chan struct{}
		filterErr       chan error
		addresses       = []common.Address{{}}
	)

	// Drain events and join the query goroutine if the test exits early; it
	// may be blocked sending an event to the unbuffered hook.
	t.Cleanup(func() {
		if filterCancel != nil {
			filterCancel()
		}
		if filterDone == nil {
			return
		}
		for {
			select {
			case _, ok := <-filter.rangeLogsTestHook:
				if !ok {
					// The hook is closed by rangeLogs before Logs returns;
					// wait for the query goroutine to finish as well.
					<-filterDone
					return
				}
			case <-filterDone:
				return
			}
		}
	})

	expEvent := func(exp rangeLogsTestEvent) {
		event++
		ev := <-filter.rangeLogsTestHook
		if ev != exp {
			t.Fatalf("Test case #%d: wrong test event #%d received (got %v, expected %v)", testCase, event, ev, exp)
		}
	}

	newFilter := func(begin, end int64) {
		if filterCancel != nil {
			filterCancel()
			<-filterDone
		}
		testCase++
		event = 0
		filter = sys.NewRangeFilter(begin, end, addresses, nil, 0)
		filter.rangeLogsTestHook = make(chan rangeLogsTestEvent)
		ctx, cancel := context.WithCancel(context.Background())
		filterCancel = cancel
		filterDone = make(chan struct{})
		filterErr = make(chan error, 1)
		go func(filter *Filter) {
			defer close(filterDone)
			_, err := filter.Logs(ctx)
			filterErr <- err
		}(filter)
		expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 0, 0})
	}

	expDone := func() {
		expEvent(rangeLogsTestEvent{rangeLogsTestDone, 0, 0})
		if err := <-filterErr; err != nil {
			t.Fatalf("Test case #%d: Logs returned error: %v", testCase, err)
		}
	}

	updateHead := func() {
		head := bc.CurrentBlock()
		backend.fm.SetTarget(filtermaps.NewChainView(backend, head.Number.Uint64(), head.Hash()), 0, 0)
		backend.fm.WaitIdle()
	}

	// test case #1
	newFilter(300, 500)
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 401, 500})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 401, 500})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 401, 500})
	expEvent(rangeLogsTestEvent{rangeLogsTestUnindexed, 300, 400})
	if _, err := bc.InsertChain(chain[600:700]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 300, 500})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 300, 500}) // unindexed search is not affected by trimmed tail
	expDone()

	// test case #2
	backend.matcherLookupHook = func() {
		filter.rangeLogsTestHook <- rangeLogsTestEvent{rangeLogsTestIndexedLookup, 501, 501}
	}
	newFilter(400, int64(rpc.LatestBlockNumber))
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 501, 700})
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexedLookup, 501, 501})
	if _, err := bc.InsertChain(chain[700:800]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 501, 700})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 601, 698})
	expEvent(rangeLogsTestEvent{rangeLogsTestUnindexed, 400, 600})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 400, 698})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 400, 698})
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 699, 800})
	if err := bc.SetHead(750); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 400, 800})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 400, 748})
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 749, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 400, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 400, 750})
	expDone()
	backend.matcherLookupHook = nil

	// test case #3
	// Pause after both pointer reads so the rewind cannot split them.
	releaseLookup := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseLookup) }) }
	t.Cleanup(release)
	backend.matcherLookupAfter = 2
	backend.matcherLookupHook = func() {
		filter.rangeLogsTestHook <- rangeLogsTestEvent{rangeLogsTestIndexedLookup, 750, 750}
		<-releaseLookup
	}
	newFilter(int64(rpc.LatestBlockNumber), int64(rpc.LatestBlockNumber))
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 750, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexedLookup, 750, 750})
	if err := bc.SetHead(740); err != nil {
		t.Fatal(err)
	}
	updateHead()
	release()
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 750, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 0, 0})
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 740, 740})
	if _, err := bc.InsertChain(chain[740:750]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 740, 740})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 0, 0})
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 750, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 750, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 750, 750})
	expDone()
	backend.matcherLookupHook = nil
	backend.matcherLookupAfter = 0

	// test case #4
	newFilter(400, int64(rpc.LatestBlockNumber))
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 551, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 551, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 551, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestUnindexed, 400, 550})
	if _, err := bc.InsertChain(chain[750:1000]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 400, 750})
	// results already validated stay valid even though tail pruning removed
	// most of their indexed coverage
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 400, 750})
	expEvent(rangeLogsTestEvent{rangeLogsTestUnindexed, 751, 1000})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 400, 1000})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 400, 1000})
	expDone()

	// test case #5
	// A query that extends past the indexed head must keep the unindexed
	// head scan instead of repeating it on every matcher sync.
	if _, err := bc.InsertChain(chain[1000:1005]); err != nil {
		t.Fatal(err)
	}
	newFilter(900, int64(rpc.LatestBlockNumber))
	expEvent(rangeLogsTestEvent{rangeLogsTestIndexed, 900, 1000})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 900, 1000})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 900, 1000})
	expEvent(rangeLogsTestEvent{rangeLogsTestUnindexed, 1001, 1005})
	expEvent(rangeLogsTestEvent{rangeLogsTestSync, 900, 1005})
	expEvent(rangeLogsTestEvent{rangeLogsTestTrimmed, 900, 1005})
	expDone()
}
