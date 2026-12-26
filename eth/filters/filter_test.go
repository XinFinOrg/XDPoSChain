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
	"fmt"
	"math"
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
		view, err := f.newChainView(ctx, f.latestHeader(ctx))
		if err != nil {
			t.Fatalf("could not create the chain view: %v", err)
		}
		if view == nil {
			t.Fatal("could not create the chain view")
		}
		before := backend.headerLookups.Load()
		if _, _, _, err := f.unindexedLogs(ctx, view, 3, 10); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if calls := backend.headerLookups.Load() - before; calls != 0 {
			t.Fatalf("%d block headers were looked up after the request was cancelled", calls)
		}
	})
}

// failingLvMatcherBackend makes the indexed lookup fail before reading filter
// maps so indexed search paths can be tested in isolation.
type failingLvMatcherBackend struct {
	staleViewMatcherBackend
}

func (m *failingLvMatcherBackend) GetBlockLvPointer(context.Context, uint64) (uint64, error) {
	return 0, errors.New("index unavailable")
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

func TestSyncMatcherRejectsRangesAboveHead(t *testing.T) {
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

	for _, tt := range []struct {
		name        string
		first, last uint64
		want        error
	}{
		{"explicit end above head", 1, 3, errBlockRangeIntoFuture},
		{"range entirely above head", 4, 5, errBlockRangeIntoFuture},
		{"start beyond latest end", 4, math.MaxUint64, errInvalidBlockRange},
	} {
		t.Run(tt.name, func(t *testing.T) {
			session := &searchSession{
				ctx:        context.Background(),
				filter:     sys.NewRangeFilter(1, 3, nil, nil, 0),
				mb:         &staleViewMatcherBackend{},
				firstBlock: tt.first,
				lastBlock:  tt.last,
			}
			if err := session.syncMatcher(); err != tt.want {
				t.Fatalf("syncMatcher returned %v, want %v", err, tt.want)
			}
		})
	}
}

func TestIndexedSearchDoesNotLookupPendingHashes(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		base         = &types.Header{Number: big.NewInt(0), Extra: []byte("genesis")}
		block1       = &types.Header{Number: big.NewInt(1), ParentHash: base.Hash(), Extra: []byte("one")}
		head         = &types.Header{Number: big.NewInt(2), ParentHash: block1.Hash(), Extra: []byte("head")}
	)
	defer db.Close()
	for _, h := range []*types.Header{base, block1, head} {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, head.Hash())

	view := filtermaps.NewChainView(backend, 2, head.Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	session := &searchSession{
		ctx:    context.Background(),
		filter: sys.NewRangeFilter(1, 1, []common.Address{{0x01}}, nil, 0),
		mb: &failingLvMatcherBackend{staleViewMatcherBackend: staleViewMatcherBackend{syncRange: filtermaps.SyncRange{
			IndexedView:   view,
			IndexedBlocks: common.NewRange[uint64](0, 3),
			ValidBlocks:   common.NewRange[uint64](0, 3),
		}}},
		chainView: view,
	}
	before := backend.headerLookups.Load()
	if _, err := session.searchInRange(common.NewRange[uint64](1, 1), true); !errors.Is(err, errIndexUnavailable) {
		t.Fatalf("indexed search returned %v, want %v", err, errIndexUnavailable)
	}
	if calls := backend.headerLookups.Load() - before; calls != 0 {
		t.Fatalf("indexed search performed %d chain view header lookups, want 0", calls)
	}
	if session.pending == nil || !session.pending.indexed {
		t.Fatalf("expected indexed pending scan, got %+v", session.pending)
	}
}

func TestSyncMatcherLatestEndRangeLimit(t *testing.T) {
	var (
		db      = rawdb.NewMemoryDatabase()
		headers = make([]*types.Header, 21)
		_, sys  = newTestFilterSystem(db, Config{})
	)
	defer db.Close()
	headers[0] = &types.Header{Number: big.NewInt(0), Extra: []byte("genesis")}
	for i := 1; i < len(headers); i++ {
		headers[i] = &types.Header{
			Number:     big.NewInt(int64(i)),
			ParentHash: headers[i-1].Hash(),
			Extra:      []byte{byte(i)},
		}
	}
	for _, h := range headers {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, headers[5].Hash())

	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(0, rpc.LatestBlockNumber.Int64(), nil, nil, 5),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 0,
		lastBlock:  math.MaxUint64,
	}
	if err := session.syncMatcher(); err != nil {
		t.Fatalf("syncMatcher at head 5 returned error: %v", err)
	}
	if session.searchRange.First() != 0 || session.searchRange.Last() != 5 {
		t.Fatalf("unexpected search range at head 5: %v", session.searchRange)
	}
	// A one-block rewind must be followed by the "latest" end.
	rawdb.WriteHeadBlockHash(db, headers[4].Hash())
	if err := session.syncMatcher(); err != nil {
		t.Fatalf("syncMatcher after rewind returned error: %v", err)
	}
	if session.searchRange.First() != 0 || session.searchRange.Last() != 4 {
		t.Fatalf("latest end did not follow rewind: %v", session.searchRange)
	}
	// Upward growth stays bounded by the configured range limit.
	rawdb.WriteHeadBlockHash(db, headers[20].Hash())
	if err := session.syncMatcher(); err != nil {
		t.Fatalf("syncMatcher after growth returned error: %v", err)
	}
	if session.searchRange.First() != 0 || session.searchRange.Last() != 5 {
		t.Fatalf("latest end was not capped by range limit: %v", session.searchRange)
	}
}

func TestSyncMatcherClearsMatchesOnMidRangeRewind(t *testing.T) {
	var (
		db        = rawdb.NewMemoryDatabase()
		_, sys    = newTestFilterSystem(db, Config{})
		header99  = &types.Header{Number: big.NewInt(99)}
		header100 = &types.Header{Number: big.NewInt(100), ParentHash: header99.Hash()}
	)
	defer db.Close()

	rawdb.WriteHeader(db, header99)
	rawdb.WriteHeader(db, header100)
	rawdb.WriteCanonicalHash(db, header99.Hash(), 99)
	rawdb.WriteCanonicalHash(db, header100.Hash(), 100)
	rawdb.WriteHeadBlockHash(db, header100.Hash())

	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(90, 100, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 90,
		lastBlock:  100,
		matchRange: common.NewRange[uint64](90, 11),
		matches:    []*types.Log{{BlockNumber: 90}},
		validRanges: []validatedRange{{
			blocks:  common.NewRange[uint64](90, 11),
			endHash: header100.Hash(),
		}},
	}
	// Rewind the head into the middle of the searched range.
	rawdb.WriteHeadBlockHash(db, header99.Hash())
	if err := session.syncMatcher(); err != errBlockRangeIntoFuture {
		t.Fatalf("syncMatcher returned %v, want %v", err, errBlockRangeIntoFuture)
	}
	if !session.matchRange.IsEmpty() || len(session.matches) != 0 || len(session.validRanges) != 0 {
		t.Fatalf("stale results survived mid-range rewind: range=%v logs=%d valid=%d",
			session.matchRange, len(session.matches), len(session.validRanges))
	}
}

func TestSyncMatcherClearsMatchesOnInvalidRange(t *testing.T) {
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
		filter:     sys.NewRangeFilter(4, rpc.LatestBlockNumber.Int64(), nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 4,
		lastBlock:  math.MaxUint64,
		matchRange: common.NewRange[uint64](4, 1),
		matches:    []*types.Log{{BlockNumber: 4}},
		validRanges: []validatedRange{{
			blocks:  common.NewRange[uint64](4, 1),
			endHash: head.Hash(),
		}},
		pending: &pendingScan{blocks: common.NewRange[uint64](4, 1), indexed: true},
	}
	if err := session.syncMatcher(); err != errInvalidBlockRange {
		t.Fatalf("syncMatcher returned %v, want %v", err, errInvalidBlockRange)
	}
	if !session.matchRange.IsEmpty() || len(session.matches) != 0 || len(session.validRanges) != 0 || session.pending != nil {
		t.Fatalf("stale state survived invalid range: range=%v logs=%d valid=%d pending=%v",
			session.matchRange, len(session.matches), len(session.validRanges), session.pending)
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

func (b *failingIndexBackend) NewMatcherBackendWithContext(context.Context) (filtermaps.MatcherBackend, error) {
	return b.mb, nil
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

func TestRangeLogsRejectsStaleIndexView(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		addr         = common.HexToAddress("0x1111111111111111111111111111111111111111")
		gspec        = &core.Genesis{
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
	)
	defer db.Close()

	if _, err := gspec.Commit(db); err != nil {
		t.Fatal(err)
	}
	chainA, receiptsA := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 3, func(i int, gen *core.BlockGen) {
		if i == 1 {
			gen.AddUncheckedReceipt(makeReceipt(addr))
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		}
	})
	chainB, receiptsB := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 3, func(i int, gen *core.BlockGen) {
		if i == 1 {
			gen.SetExtra([]byte("b"))
		}
	})
	publish := func(chain []*types.Block, receipts []types.Receipts) {
		for i, block := range chain {
			rawdb.WriteBlock(db, block)
			rawdb.WriteCanonicalHash(db, block.Hash(), block.NumberU64())
			rawdb.WriteHeadBlockHash(db, block.Hash())
			rawdb.WriteReceipts(db, block.Hash(), block.NumberU64(), receipts[i])
		}
	}
	publish(chainA, receiptsA)
	backend.startFilterMaps(0, false, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	// Publish the replacement branch without notifying the indexer, so the
	// indexed view still points at branch A.
	publish(chainB, receiptsB)

	logs, err := sys.NewRangeFilter(2, 2, []common.Address{addr}, nil, 0).Logs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 0 {
		t.Fatalf("query returned %d logs from the replaced branch", len(logs))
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

// staleHeadBackend serves a fixed executed head while the database already
// holds a newer head block marker, reproducing the interval between
// writeHeadBlock's batch commit and its in-memory head update.
type staleHeadBackend struct {
	*testBackend
	head *types.Header
}

func (b *staleHeadBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	if blockNr == rpc.LatestBlockNumber {
		return b.head, nil
	}
	return b.testBackend.HeaderByNumber(ctx, blockNr)
}

func TestSearchRejectsReorgBetweenHeadReads(t *testing.T) {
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

	backend := &testBackend{db: db}
	view := filtermaps.NewChainView(backend, 3, a3.Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	// The reorg batch has landed: canonical(2) and the head block marker
	// name B2 while the executed head the filter reads is still A3.
	rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
	rawdb.WriteHeadBlockHash(db, b2.Hash())

	sys := NewFilterSystem(&staleHeadBackend{testBackend: backend, head: a3}, Config{})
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
	if len(session.validRanges) != 0 {
		t.Fatalf("pending indexed scan was validated across a publication window: %d ranges", len(session.validRanges))
	}
	if !session.matchRange.IsEmpty() || len(session.matches) != 0 {
		t.Fatalf("indexed results validated across a publication window were kept: range=%v logs=%d", session.matchRange, len(session.matches))
	}
	if !session.indexViewStale || !session.forceUnindexed {
		t.Fatal("expected the session to stay on the unindexed path")
	}

	unindexed := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(2, 2, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 2,
		lastBlock:  2,
	}
	unindexed.matchRange = common.NewRange[uint64](2, 1)
	unindexed.matches = []*types.Log{{BlockNumber: 2}}
	unindexed.pending = &pendingScan{
		blocks:    common.NewRange[uint64](2, 1),
		indexed:   false,
		startHash: base.Hash(),
		endHash:   b2.Hash(),
	}
	if err := unindexed.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if len(unindexed.validRanges) != 0 {
		t.Fatalf("pending unindexed scan was validated across a publication window: %d ranges", len(unindexed.validRanges))
	}
	if !unindexed.matchRange.IsEmpty() || len(unindexed.matches) != 0 {
		t.Fatalf("unindexed results validated across a publication window were kept: range=%v logs=%d", unindexed.matchRange, len(unindexed.matches))
	}
}

type stalledHeadBackend struct {
	*fixedMatcherBackend
	head *types.Header
}

func (b *stalledHeadBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	if blockNr == rpc.LatestBlockNumber {
		return b.head, nil
	}
	return b.fixedMatcherBackend.testBackend.HeaderByNumber(ctx, blockNr)
}

func TestLogsBoundsRetriesWhileHeadUnchanged(t *testing.T) {
	var (
		db   = rawdb.NewMemoryDatabase()
		base = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		a2   = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("a2")}
		b2   = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("b2")}
	)
	defer db.Close()
	for _, h := range []*types.Header{base, a2, b2} {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, b2.Hash(), 2)
	rawdb.WriteHeadBlockHash(db, b2.Hash())

	mb := &countingMatcherBackend{}
	backend := &stalledHeadBackend{
		fixedMatcherBackend: &fixedMatcherBackend{testBackend: &testBackend{db: db}, mb: mb},
		head:                a2,
	}
	sys := NewFilterSystem(backend, Config{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := sys.NewRangeFilter(2, 2, []common.Address{{0x01}}, nil, 0).Logs(ctx)
	if !errors.Is(err, errChainReorg) {
		t.Fatalf("Logs returned %v, want bounded retryable reorg error", err)
	}
	if mb.syncCalls > maxSearchRetries+1 {
		t.Fatalf("Logs synchronized %d times, want at most %d", mb.syncCalls, maxSearchRetries+1)
	}
}

func TestSearchRejectsUnindexedScanAcrossPublishedReorg(t *testing.T) {
	var (
		db   = rawdb.NewMemoryDatabase()
		base = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		a2   = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("a2")}
		a3   = &types.Header{Number: big.NewInt(3), ParentHash: a2.Hash(), Extra: []byte("a3")}
		a4   = &types.Header{Number: big.NewInt(4), ParentHash: a3.Hash(), Extra: []byte("a4")}
		a5   = &types.Header{Number: big.NewInt(5), ParentHash: a4.Hash(), Extra: []byte("a5")}
		b3   = &types.Header{Number: big.NewInt(3), ParentHash: a2.Hash(), Extra: []byte("b3")}
	)
	defer db.Close()
	for _, h := range []*types.Header{base, a2, a3, a4, a5, b3} {
		rawdb.WriteHeader(db, h)
	}
	// The reorg batch has already written the new branch's marker and
	// canonical mappings at block 3 while stale mappings for the old branch
	// remain above it and the executed head still reads a5.
	rawdb.WriteCanonicalHash(db, base.Hash(), 1)
	rawdb.WriteCanonicalHash(db, a2.Hash(), 2)
	rawdb.WriteCanonicalHash(db, b3.Hash(), 3)
	rawdb.WriteCanonicalHash(db, a4.Hash(), 4)
	rawdb.WriteCanonicalHash(db, a5.Hash(), 5)
	rawdb.WriteHeadBlockHash(db, b3.Hash())

	backend := &testBackend{db: db}
	sys := NewFilterSystem(&staleHeadBackend{testBackend: backend, head: a5}, Config{})
	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(4, 5, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 4,
		lastBlock:  5,
	}
	session.matchRange = common.NewRange[uint64](4, 2)
	session.matches = []*types.Log{{BlockNumber: 4}, {BlockNumber: 5}}
	session.pending = &pendingScan{
		blocks:    common.NewRange[uint64](4, 2),
		indexed:   false,
		startHash: a4.Hash(),
		endHash:   a5.Hash(),
	}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if len(session.validRanges) != 0 {
		t.Fatalf("pending unindexed scan was validated against a published reorg: %d ranges", len(session.validRanges))
	}
	if !session.matchRange.IsEmpty() || len(session.matches) != 0 {
		t.Fatalf("unindexed results from a conflicting published reorg were kept: range=%v logs=%d", session.matchRange, len(session.matches))
	}
}

func TestSearchRejectsDeepReorgMarker(t *testing.T) {
	var (
		db      = rawdb.NewMemoryDatabase()
		headers = make([]*types.Header, 131) // 0..130
	)
	defer db.Close()
	headers[0] = &types.Header{Number: big.NewInt(0), Extra: []byte("genesis")}
	for i := 1; i < len(headers); i++ {
		headers[i] = &types.Header{
			Number:     big.NewInt(int64(i)),
			ParentHash: headers[i-1].Hash(),
			Extra:      []byte{byte(i)},
		}
	}
	replacement := &types.Header{Number: big.NewInt(1), ParentHash: headers[0].Hash(), Extra: []byte("replacement")}
	for _, h := range headers {
		rawdb.WriteHeader(db, h)
	}
	rawdb.WriteHeader(db, replacement)
	for _, h := range headers {
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	// The deep reorg batch moved the head marker and canonical block 1 to the
	// replacement branch while stale canonical mappings above it still name
	// the old branch and the in-memory head still reads old block 130.
	rawdb.WriteCanonicalHash(db, replacement.Hash(), 1)
	rawdb.WriteHeadBlockHash(db, replacement.Hash())

	head := headers[len(headers)-1]
	backend := &testBackend{db: db}
	sys := NewFilterSystem(&staleHeadBackend{testBackend: backend, head: head}, Config{})
	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(2, 130, nil, nil, 0),
		mb:         &staleViewMatcherBackend{},
		firstBlock: 2,
		lastBlock:  130,
	}
	session.matchRange = common.NewRange[uint64](2, 129)
	session.matches = []*types.Log{{BlockNumber: 2}}
	session.pending = &pendingScan{
		blocks:    common.NewRange[uint64](2, 129),
		indexed:   false,
		startHash: headers[2].Hash(),
		endHash:   head.Hash(),
	}
	if got := session.headState(head); got != headConflicting {
		t.Fatalf("deep reorg marker head state = %v, want conflicting", got)
	}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if len(session.validRanges) != 0 {
		t.Fatalf("pending scan was validated across a deep reorg marker: %d ranges", len(session.validRanges))
	}
	if !session.matchRange.IsEmpty() || len(session.matches) != 0 {
		t.Fatalf("unindexed results from a replaced branch were kept: range=%v logs=%d", session.matchRange, len(session.matches))
	}
}

func TestSearchKeepsCoverageAcrossHeadExtension(t *testing.T) {
	var (
		db     = rawdb.NewMemoryDatabase()
		base   = &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
		block2 = &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("two")}
		block3 = &types.Header{Number: big.NewInt(3), ParentHash: block2.Hash(), Extra: []byte("three")}
	)
	defer db.Close()
	for _, h := range []*types.Header{base, block2, block3} {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	// The child publication has committed its canonical mappings and head
	// marker while the executed head still reads block2.
	rawdb.WriteHeadBlockHash(db, block3.Hash())

	backend := &testBackend{db: db}
	view := filtermaps.NewChainView(backend, 2, block2.Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	sys := NewFilterSystem(&staleHeadBackend{testBackend: backend, head: block2}, Config{})
	session := &searchSession{
		ctx:        context.Background(),
		filter:     sys.NewRangeFilter(1, 2, nil, nil, 0),
		mb:         &staleViewMatcherBackend{syncRange: filtermaps.SyncRange{IndexedView: view, IndexedBlocks: common.NewRange[uint64](0, 3), ValidBlocks: common.NewRange[uint64](0, 3)}},
		firstBlock: 1,
		lastBlock:  2,
		validRanges: []validatedRange{{
			blocks:    common.NewRange[uint64](1, 2),
			startHash: base.Hash(),
			endHash:   block2.Hash(),
		}},
	}
	if err := session.syncMatcher(); err != nil {
		t.Fatal(err)
	}
	if session.indexViewStale || session.forceUnindexed {
		t.Fatal("verified forward extension forced unindexed fallback")
	}
	if len(session.validRanges) != 1 {
		t.Fatalf("verified forward extension discarded coverage: %d ranges", len(session.validRanges))
	}
}

type fastSyncPivotBackend struct {
	*fixedMatcherBackend
	pivot *types.Header
}

func (b *fastSyncPivotBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	if blockNr == rpc.LatestBlockNumber {
		return b.pivot, nil
	}
	return b.fixedMatcherBackend.testBackend.HeaderByNumber(ctx, blockNr)
}

func (b *fastSyncPivotBackend) FastSyncPivot() *types.Header {
	return b.pivot
}

func TestRangeLogsAcceptsFastSyncPivot(t *testing.T) {
	for _, blocks := range []int{2, maxMarkerWalk + 2} {
		t.Run(fmt.Sprintf("%d-blocks", blocks), func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			headers := make([]*types.Header, blocks)
			for i := range headers {
				headers[i] = &types.Header{
					Number: big.NewInt(int64(i + 1)),
					Extra:  []byte(fmt.Sprintf("header %d", i+1)),
				}
				if i > 0 {
					headers[i].ParentHash = headers[i-1].Hash()
				}
				rawdb.WriteHeader(db, headers[i])
				rawdb.WriteCanonicalHash(db, headers[i].Hash(), headers[i].Number.Uint64())
			}
			// FastSyncCommitHead advances the executed head without updating the
			// head block marker, leaving the older marker on the pivot's chain.
			rawdb.WriteHeadBlockHash(db, headers[0].Hash())
			pivot := headers[len(headers)-1]
			mb := &countingMatcherBackend{}
			backend := &fastSyncPivotBackend{
				fixedMatcherBackend: &fixedMatcherBackend{
					testBackend: &testBackend{db: db},
					mb:          mb,
				},
				pivot: pivot,
			}
			sys := NewFilterSystem(backend, Config{})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			logs, err := sys.NewRangeFilter(1, pivot.Number.Int64(), []common.Address{{0x01}}, nil, 0).Logs(ctx)
			if err != nil {
				t.Fatalf("Logs rejected committed fast sync pivot: %v", err)
			}
			if len(logs) != 0 {
				t.Fatalf("unexpected logs: %v", logs)
			}
			if mb.syncCalls != 2 {
				t.Fatalf("Logs synchronized %d times, want 2 (no rescan)", mb.syncCalls)
			}
		})
	}
}

func TestRangeLogsAcceptsFastSyncPivotOnDifferentBranch(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	newHeaders := make([]*types.Header, 3)
	for i := range newHeaders {
		newHeaders[i] = &types.Header{
			Number: big.NewInt(int64(i + 1)),
			Extra:  []byte(fmt.Sprintf("new %d", i+1)),
		}
		if i > 0 {
			newHeaders[i].ParentHash = newHeaders[i-1].Hash()
		}
		rawdb.WriteHeader(db, newHeaders[i])
		rawdb.WriteCanonicalHash(db, newHeaders[i].Hash(), newHeaders[i].Number.Uint64())
	}
	oldHead := &types.Header{Number: big.NewInt(2), ParentHash: newHeaders[0].Hash(), Extra: []byte("old 2")}
	rawdb.WriteHeader(db, oldHead)
	// The persisted head marker names the replaced branch, while LastFast can
	// still name that old fork after the new pivot was committed.
	rawdb.WriteHeadBlockHash(db, oldHead.Hash())
	pivot := newHeaders[len(newHeaders)-1]
	rawdb.WriteHeadFastBlockHash(db, oldHead.Hash())

	mb := &countingMatcherBackend{}
	backend := &fastSyncPivotBackend{
		fixedMatcherBackend: &fixedMatcherBackend{
			testBackend: &testBackend{db: db},
			mb:          mb,
		},
		pivot: pivot,
	}
	sys := NewFilterSystem(backend, Config{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	logs, err := sys.NewRangeFilter(1, pivot.Number.Int64(), []common.Address{{0x01}}, nil, 0).Logs(ctx)
	if err != nil {
		t.Fatalf("Logs rejected committed fast sync pivot on a different branch: %v", err)
	}
	if len(logs) != 0 {
		t.Fatalf("unexpected logs: %v", logs)
	}
	if mb.syncCalls != 2 {
		t.Fatalf("Logs synchronized %d times, want 2 (no rescan)", mb.syncCalls)
	}
}

type cancelOnHeaderLookupBackend struct {
	*fastSyncPivotBackend
	cancel context.CancelFunc
	onCall int
	calls  int
}

func (b *cancelOnHeaderLookupBackend) HeaderByHash(ctx context.Context, hash common.Hash) (*types.Header, error) {
	b.calls++
	if b.calls == b.onCall {
		b.cancel()
	}
	return b.fastSyncPivotBackend.HeaderByHash(ctx, hash)
}
func (b *cancelOnHeaderLookupBackend) HeaderByHashAndNumber(hash common.Hash, number uint64) *types.Header {
	hdr, _ := b.HeaderByHash(context.Background(), hash)
	if hdr == nil || hdr.Number == nil || hdr.Number.Uint64() != number {
		return nil
	}
	return hdr
}

func TestHeadCanonicalBoundsMarkerWalk(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	var (
		headers = make([]*types.Header, 130)
		parent  common.Hash
	)
	for i := range headers {
		headers[i] = &types.Header{
			Number:     big.NewInt(int64(i + 1)),
			ParentHash: parent,
			Extra:      []byte{byte(i)},
		}
		parent = headers[i].Hash()
		rawdb.WriteHeader(db, headers[i])
		rawdb.WriteCanonicalHash(db, headers[i].Hash(), headers[i].Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, headers[0].Hash())
	pivot := headers[len(headers)-1]
	backend := &fastSyncPivotBackend{
		fixedMatcherBackend: &fixedMatcherBackend{testBackend: &testBackend{db: db}, mb: &staleViewMatcherBackend{}},
		pivot:               pivot,
	}
	sys := NewFilterSystem(backend, Config{})
	session := &searchSession{ctx: context.Background(), filter: sys.NewRangeFilter(1, 130, nil, nil, 0)}
	before := backend.fixedMatcherBackend.testBackend.headerLookups.Load()
	if got := session.headState(pivot); got != headUnproven {
		t.Fatalf("pivot with an over-bound marker gap got state %v, want unproven", got)
	}
	if got := backend.fixedMatcherBackend.testBackend.headerLookups.Load() - before; got > maxMarkerWalk {
		t.Fatalf("over-bound marker check performed %d header lookups", got)
	}
}

func TestHeadCanonicalHonorsCancellation(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	base := &types.Header{Number: big.NewInt(1), Extra: []byte("base")}
	block2 := &types.Header{Number: big.NewInt(2), ParentHash: base.Hash(), Extra: []byte("two")}
	pivot := &types.Header{Number: big.NewInt(3), ParentHash: block2.Hash(), Extra: []byte("pivot")}
	for _, h := range []*types.Header{base, block2, pivot} {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, base.Hash())
	backend := &fastSyncPivotBackend{
		fixedMatcherBackend: &fixedMatcherBackend{testBackend: &testBackend{db: db}, mb: &staleViewMatcherBackend{}},
		pivot:               pivot,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	canceling := &cancelOnHeaderLookupBackend{fastSyncPivotBackend: backend, cancel: cancel, onCall: 2}
	sys := NewFilterSystem(canceling, Config{})
	filter := sys.NewRangeFilter(1, 3, nil, nil, 0)
	session := &searchSession{ctx: ctx, filter: filter}
	if got := session.headState(pivot); got != headConflicting {
		t.Fatalf("canceled ancestry walk got state %v, want conflicting", got)
	}
	if canceling.calls != 2 {
		t.Fatalf("ancestry walk ran %d header lookups after cancellation, want 2", canceling.calls)
	}
	canceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	canceledSession := &searchSession{ctx: canceled, filter: filter}
	if got := canceledSession.headState(pivot); got != headConflicting {
		t.Fatalf("canceled session got state %v, want conflicting", got)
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

func TestUnindexedLogsMissingHeader(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		headers      = make([]*types.Header, 11)
	)
	defer db.Close()
	headers[0] = &types.Header{Number: big.NewInt(0), Extra: []byte("genesis")}
	for i := 1; i < len(headers); i++ {
		headers[i] = &types.Header{
			Number:     big.NewInt(int64(i)),
			ParentHash: headers[i-1].Hash(),
			Extra:      []byte{byte(i)},
		}
	}
	for _, h := range headers {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, headers[10].Hash())

	view := filtermaps.NewChainView(backend, 10, headers[10].Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	rawdb.DeleteHeader(db, headers[5].Hash(), 5)

	f := sys.NewRangeFilter(5, 5, nil, nil, 0)
	_, _, _, err := f.unindexedLogs(context.Background(), view, 5, 5)
	if err == nil || errors.Is(err, errChainReorg) {
		t.Fatalf("missing header returned %v, want non-reorg error", err)
	}
	if err.Error() != "header not found" {
		t.Fatalf("missing header returned %q, want %q", err, "header not found")
	}
}

type fixedMatcherBackend struct {
	*testBackend
	mb filtermaps.MatcherBackend
}

func (b *fixedMatcherBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	return b.mb
}

func (b *fixedMatcherBackend) NewMatcherBackendWithContext(context.Context) (filtermaps.MatcherBackend, error) {
	return b.mb, nil
}

func TestLogsMissingHeaderEndToEnd(t *testing.T) {
	var (
		db      = rawdb.NewMemoryDatabase()
		headers = make([]*types.Header, 11)
	)
	defer db.Close()
	headers[0] = &types.Header{Number: big.NewInt(0), Extra: []byte("genesis")}
	for i := 1; i < len(headers); i++ {
		headers[i] = &types.Header{
			Number:     big.NewInt(int64(i)),
			ParentHash: headers[i-1].Hash(),
			Extra:      []byte{byte(i)},
		}
	}
	for _, h := range headers {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, headers[10].Hash())
	rawdb.DeleteHeader(db, headers[5].Hash(), 5)

	backend := &fixedMatcherBackend{testBackend: &testBackend{db: db}, mb: &staleViewMatcherBackend{}}
	sys := NewFilterSystem(backend, Config{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := sys.NewRangeFilter(5, 5, nil, nil, 0).Logs(ctx)
	if err == nil || err.Error() != "header not found" {
		t.Fatalf("Logs returned %v, want header not found", err)
	}
}

type rewindBlockDataBackend struct {
	*testBackend
	target common.Hash
	rewind func()
}

func (b *rewindBlockDataBackend) HeaderByHashAndNumber(hash common.Hash, number uint64) *types.Header {
	hdr := b.testBackend.GetHeader(hash, number)
	if hash == b.target && b.rewind != nil {
		rewind := b.rewind
		b.rewind = nil
		rewind()
	}
	return hdr
}

func (b *rewindBlockDataBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	return &staleViewMatcherBackend{}
}

func (b *rewindBlockDataBackend) NewMatcherBackendWithContext(context.Context) (filtermaps.MatcherBackend, error) {
	return &staleViewMatcherBackend{}, nil
}

func TestUnindexedLogsRetriesAfterBlockDataRemoved(t *testing.T) {
	addr := common.Address{0x01}
	for _, test := range []struct {
		name      string
		storeLogs bool
		wantLogs  int
		wantErr   string
		doRewind  bool
	}{
		{name: "receipts removed after rewind", doRewind: true},
		{name: "body removed after rewind", storeLogs: true, doRewind: true},
		{name: "canonical storage error", wantErr: "failed to get logs"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var (
				db      = rawdb.NewMemoryDatabase()
				genesis = &types.Header{Number: big.NewInt(0), Extra: []byte("genesis")}
				block1  = &types.Header{Number: big.NewInt(1), ParentHash: genesis.Hash(), Extra: []byte("one")}
				receipt = makeReceipt(addr)
				head    = &types.Header{Number: big.NewInt(2), ParentHash: block1.Hash(), Extra: []byte("two"), Bloom: types.CreateBloom(types.Receipts{receipt})}
			)
			defer db.Close()
			for _, h := range []*types.Header{genesis, block1, head} {
				rawdb.WriteHeader(db, h)
				rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
			}
			rawdb.WriteHeadBlockHash(db, head.Hash())
			if test.storeLogs {
				rawdb.WriteReceipts(db, head.Hash(), 2, types.Receipts{receipt})
			}
			backend := &rewindBlockDataBackend{testBackend: &testBackend{db: db}, target: head.Hash()}
			if test.doRewind {
				backend.rewind = func() {
					rawdb.DeleteCanonicalHash(db, 2)
					rawdb.WriteHeadBlockHash(db, block1.Hash())
				}
			}
			sys := NewFilterSystem(backend, Config{})
			logs, err := sys.NewRangeFilter(1, int64(rpc.LatestBlockNumber), []common.Address{addr}, nil, 0).Logs(context.Background())
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("Logs returned %v, want error containing %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Logs returned error after rewind: %v", err)
			}
			if len(logs) != test.wantLogs {
				t.Fatalf("unexpected logs: %v", logs)
			}
			if test.doRewind && backend.rewind != nil {
				t.Fatal("block data removal hook did not run")
			}
		})
	}
}

type rewindHeaderMatcherBackend struct {
	*fixedMatcherBackend
	rewindHash common.Hash
	rewind     func()
}

func (b *rewindHeaderMatcherBackend) HeaderByHash(ctx context.Context, hash common.Hash) (*types.Header, error) {
	if hash == b.rewindHash && b.rewind != nil {
		rewind := b.rewind
		b.rewind = nil
		rewind()
	}
	return b.fixedMatcherBackend.testBackend.HeaderByHash(ctx, hash)
}
func (b *rewindHeaderMatcherBackend) HeaderByHashAndNumber(hash common.Hash, number uint64) *types.Header {
	hdr, _ := b.HeaderByHash(context.Background(), hash)
	if hdr == nil || hdr.Number == nil || hdr.Number.Uint64() != number {
		return nil
	}
	return hdr
}

func TestLogsRetriesAfterViewHeadRewind(t *testing.T) {
	var (
		db      = rawdb.NewMemoryDatabase()
		genesis = &types.Header{Number: big.NewInt(0), Extra: []byte("genesis")}
		block1  = &types.Header{Number: big.NewInt(1), ParentHash: genesis.Hash(), Extra: []byte("one")}
		head    = &types.Header{Number: big.NewInt(2), ParentHash: block1.Hash(), Extra: []byte("two")}
	)
	defer db.Close()
	for _, h := range []*types.Header{genesis, block1, head} {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, head.Hash())

	mb := &countingMatcherBackend{}
	backend := &rewindHeaderMatcherBackend{
		fixedMatcherBackend: &fixedMatcherBackend{testBackend: &testBackend{db: db}, mb: mb},
		rewindHash:          head.Hash(),
		rewind: func() {
			rawdb.DeleteHeader(db, head.Hash(), 2)
			rawdb.DeleteCanonicalHash(db, 2)
			rawdb.WriteHeadBlockHash(db, block1.Hash())
		},
	}
	sys := NewFilterSystem(backend, Config{})
	logs, err := sys.NewRangeFilter(1, int64(rpc.LatestBlockNumber), []common.Address{{0x01}}, nil, 0).Logs(context.Background())
	if err != nil {
		t.Fatalf("Logs returned error after view head rewind: %v", err)
	}
	if len(logs) != 0 {
		t.Fatalf("unexpected logs: %v", logs)
	}
	if backend.rewind != nil {
		t.Fatal("view head rewind hook did not run")
	}
	if mb.syncCalls < 3 {
		t.Fatalf("view head rewind did not trigger a resync: syncCalls=%d", mb.syncCalls)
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
func (b *reorgTestBackend) HeaderByHashAndNumber(hash common.Hash, number uint64) *types.Header {
	hdr, _ := b.HeaderByHash(context.Background(), hash)
	if hdr == nil || hdr.Number == nil || hdr.Number.Uint64() != number {
		return nil
	}
	return hdr
}

func (b *reorgTestBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	if b.mb == nil {
		b.mb = &countingMatcherBackend{}
	}
	return b.mb
}

func (b *reorgTestBackend) NewMatcherBackendWithContext(context.Context) (filtermaps.MatcherBackend, error) {
	return b.NewMatcherBackend(), nil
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

type notReadySyncMatcherBackend struct {
	staleViewMatcherBackend
	tryCalls  int
	syncCalls int
}

func (m *notReadySyncMatcherBackend) TrySyncLogIndex(context.Context) (filtermaps.SyncRange, bool, error) {
	m.tryCalls++
	return filtermaps.SyncRange{}, false, nil
}

func (m *notReadySyncMatcherBackend) SyncLogIndex(context.Context) (filtermaps.SyncRange, error) {
	m.syncCalls++
	return filtermaps.SyncRange{}, errors.New("blocking sync must not be called")
}

type customMatcherBackend struct {
	*testBackend
	mb filtermaps.MatcherBackend
}

func (b *customMatcherBackend) NewMatcherBackend() filtermaps.MatcherBackend { return b.mb }
func (b *customMatcherBackend) NewMatcherBackendWithContext(context.Context) (filtermaps.MatcherBackend, error) {
	return b.mb, nil
}

func TestRangeLogsUsesUnindexedWhenIndexSyncNotReady(t *testing.T) {
	var (
		db    = rawdb.NewMemoryDatabase()
		addr  = common.HexToAddress("0x1111111111111111111111111111111111111111")
		gspec = &core.Genesis{BaseFee: big.NewInt(params.InitialBaseFee), Config: params.TestChainConfig}
	)
	defer db.Close()
	_, chain, receipts := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 2, func(i int, gen *core.BlockGen) {
		if i == 1 {
			receipt := makeReceipt(addr)
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		}
	})
	gspec.MustCommit(db)
	for i, block := range chain {
		rawdb.WriteBlock(db, block)
		rawdb.WriteCanonicalHash(db, block.Hash(), block.NumberU64())
		rawdb.WriteHeadBlockHash(db, block.Hash())
		rawdb.WriteReceipts(db, block.Hash(), block.NumberU64(), receipts[i])
	}
	mb := &notReadySyncMatcherBackend{}
	backend := &customMatcherBackend{testBackend: &testBackend{db: db}, mb: mb}
	sys := NewFilterSystem(backend, Config{})
	logs, err := sys.NewRangeFilter(0, 2, []common.Address{addr}, nil, 0).Logs(context.Background())
	if err != nil {
		t.Fatalf("Logs returned error: %v", err)
	}
	if len(logs) != 1 || logs[0].BlockNumber != 2 {
		t.Fatalf("logs = %v, want one log at block 2", logs)
	}
	if mb.tryCalls != 1 {
		t.Fatalf("TrySyncLogIndex calls = %d, want 1", mb.tryCalls)
	}
	if mb.syncCalls != 0 {
		t.Fatalf("blocking SyncLogIndex calls = %d, want 0", mb.syncCalls)
	}
}

type cancelOnHeaderNumberBackend struct {
	*testBackend
	cancel context.CancelFunc
	number rpc.BlockNumber
	onCall int
	calls  int
}

func (b *cancelOnHeaderNumberBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	if blockNr == b.number {
		b.calls++
		if b.calls == b.onCall {
			b.cancel()
		}
	}
	return b.testBackend.HeaderByNumber(ctx, blockNr)
}

func TestSyncMatcherSharedRangeHonorsCancellation(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	headers := make([]*types.Header, 6)
	var parent common.Hash
	for i := range headers {
		headers[i] = &types.Header{Number: big.NewInt(int64(i)), ParentHash: parent, Extra: []byte{byte(i)}}
		parent = headers[i].Hash()
		rawdb.WriteHeader(db, headers[i])
		rawdb.WriteCanonicalHash(db, headers[i].Hash(), headers[i].Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, headers[5].Hash())
	backend := &testBackend{db: db}
	view := filtermaps.NewChainView(backend, 5, headers[5].Hash())
	if view == nil {
		t.Fatal("could not create chain view")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wrapper := &cancelOnHeaderNumberBackend{testBackend: backend, cancel: cancel, number: rpc.BlockNumber(5), onCall: 2}
	sys := NewFilterSystem(wrapper, Config{})
	session := &searchSession{
		ctx:    ctx,
		filter: sys.NewRangeFilter(1, 4, nil, nil, 0),
		mb: &staleViewMatcherBackend{syncRange: filtermaps.SyncRange{
			IndexedView:   view,
			IndexedBlocks: common.NewRange[uint64](1, 4),
			ValidBlocks:   common.NewRange[uint64](1, 4),
		}},
		chainView:  view,
		firstBlock: 1,
		lastBlock:  4,
		pending:    &pendingScan{blocks: common.NewRange[uint64](1, 4), indexed: true},
	}
	if err := session.syncMatcher(); !errors.Is(err, context.Canceled) {
		t.Fatalf("syncMatcher returned %v, want context.Canceled", err)
	}
	if wrapper.calls != 2 {
		t.Fatalf("validation performed %d header number lookups, want 2", wrapper.calls)
	}
}

type blockingSyncMatcherBackend struct {
	staleViewMatcherBackend
	syncCalls int
}

func (m *blockingSyncMatcherBackend) SyncLogIndex(ctx context.Context) (filtermaps.SyncRange, error) {
	m.syncCalls++
	<-ctx.Done()
	return filtermaps.SyncRange{}, ctx.Err()
}

type countingMatcherOpenBackend struct {
	*testBackend
	mb     filtermaps.MatcherBackend
	opened int
}

func (b *countingMatcherOpenBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	b.opened++
	return b.mb
}
func (b *countingMatcherOpenBackend) NewMatcherBackendWithContext(context.Context) (filtermaps.MatcherBackend, error) {
	b.opened++
	return b.mb, nil
}

func TestRangeLogsRejectsFutureEndBeforeOpeningMatcher(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	var headers [3]*types.Header
	for i := range headers {
		var parent common.Hash
		if i > 0 {
			parent = headers[i-1].Hash()
		}
		headers[i] = &types.Header{Number: big.NewInt(int64(i)), ParentHash: parent, Extra: []byte{byte(i)}}
		rawdb.WriteHeader(db, headers[i])
		rawdb.WriteCanonicalHash(db, headers[i].Hash(), headers[i].Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, headers[2].Hash())
	mb := &blockingSyncMatcherBackend{}
	backend := &countingMatcherOpenBackend{testBackend: &testBackend{db: db}, mb: mb}
	sys := NewFilterSystem(backend, Config{})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	logs, err := sys.NewRangeFilter(1, 3, []common.Address{{0x01}}, nil, 0).Logs(ctx)
	if err != errBlockRangeIntoFuture {
		t.Fatalf("Logs returned %v, want %v", err, errBlockRangeIntoFuture)
	}
	if len(logs) != 0 {
		t.Fatalf("unexpected logs: %v", logs)
	}
	if backend.opened != 0 {
		t.Fatalf("matcher opened %d times for a future range", backend.opened)
	}
	if mb.syncCalls != 0 {
		t.Fatalf("SyncLogIndex called %d times for a future range", mb.syncCalls)
	}
}
