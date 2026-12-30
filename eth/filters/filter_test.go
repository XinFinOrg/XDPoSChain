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
	"github.com/XinFinOrg/XDPoSChain/ethdb"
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
	backend.startFilterMaps(history, noHistory, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	filter := sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), []common.Address{addr1, addr2, addr3, addr4}, nil, 0)
	for b.Loop() {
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
	_, err = bc.InsertChain(chain)
	if err != nil {
		t.Fatal(err)
	}

	// Set block 998 as Finalized (-3)
	backend.finalized = chain[998].Header()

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

	backend.startFilterMaps(history, noHistory, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	for i, tc := range []struct {
		f    *Filter
		want string
		err  string
	}{
		{
			f:    sys.NewBlockFilter(chain[2].Hash(), []common.Address{contract}, nil),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696332","0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x3","transactionHash":"0xac8b8343d69a5c46fef5af7158f42a389bc84093a88e97e184cc4263cf85dc54","transactionIndex":"0x0","blockHash":"0x6ca3e7c5134eafd1b2ecc8a9859b7730fb5bb6411a979c612ab9af4344447f5f","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), []common.Address{contract}, [][]common.Hash{{hash1, hash2, hash3, hash4}}, 0),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x2","transactionHash":"0x3ebf3c1ea6e0282cfe845f273b2cc7e97f02145e6d0577641cd1a82d532a19c1","transactionIndex":"0x0","blockHash":"0xd1eefc4e0bd08a5cd0db3f8bad54dc775bb26663be964e2d0f31af68a95e4f6f","logIndex":"0x0","removed":false},{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696332","0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x3","transactionHash":"0xac8b8343d69a5c46fef5af7158f42a389bc84093a88e97e184cc4263cf85dc54","transactionIndex":"0x0","blockHash":"0x6ca3e7c5134eafd1b2ecc8a9859b7730fb5bb6411a979c612ab9af4344447f5f","logIndex":"0x0","removed":false},{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696334"],"data":"0x","blockNumber":"0x3e8","transactionHash":"0x21fd39694cbcc8cc5046b3b7d5200101edf9c85218da613a8851eb5e3d195241","transactionIndex":"0x0","blockHash":"0x8a4f480ed491ac2481361db69bfb3449e935deb316c6f59db5f991e9c94120b0","logIndex":"0x0","removed":false}]`,
		},
		{
			f: sys.NewRangeFilter(900, 999, []common.Address{contract}, [][]common.Hash{{hash3}}, 0),
		},
		{
			f:    sys.NewRangeFilter(990, int64(rpc.LatestBlockNumber), []common.Address{contract2}, [][]common.Hash{{hash3}}, 0),
			want: `[{"address":"0xff00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696333"],"data":"0x","blockNumber":"0x3e7","transactionHash":"0x7c42465b2bd34fb8e87bab0001ab97c47b6d57c65f17efe43e81461fef2f05a4","transactionIndex":"0x0","blockHash":"0x36361e44c70d71b8c50ec1fc2601a67dd235d02b31843ce6bfb50bc2dc62124c","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(1, 10, []common.Address{contract}, [][]common.Hash{{hash2}, {hash1}}, 0),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696332","0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x3","transactionHash":"0xac8b8343d69a5c46fef5af7158f42a389bc84093a88e97e184cc4263cf85dc54","transactionIndex":"0x0","blockHash":"0x6ca3e7c5134eafd1b2ecc8a9859b7730fb5bb6411a979c612ab9af4344447f5f","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(1, 10, nil, [][]common.Hash{{hash1, hash2}}, 0),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x2","transactionHash":"0x3ebf3c1ea6e0282cfe845f273b2cc7e97f02145e6d0577641cd1a82d532a19c1","transactionIndex":"0x0","blockHash":"0xd1eefc4e0bd08a5cd0db3f8bad54dc775bb26663be964e2d0f31af68a95e4f6f","logIndex":"0x0","removed":false},{"address":"0xff00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x2","transactionHash":"0x55b3a22ae885f9441ff8bd98fbfe54cc1b84799606aca159fac8d7a56551e426","transactionIndex":"0x1","blockHash":"0xd1eefc4e0bd08a5cd0db3f8bad54dc775bb26663be964e2d0f31af68a95e4f6f","logIndex":"0x1","removed":false},{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696332","0x0000000000000000000000000000000000000000000000000000746f70696331"],"data":"0x","blockNumber":"0x3","transactionHash":"0xac8b8343d69a5c46fef5af7158f42a389bc84093a88e97e184cc4263cf85dc54","transactionIndex":"0x0","blockHash":"0x6ca3e7c5134eafd1b2ecc8a9859b7730fb5bb6411a979c612ab9af4344447f5f","logIndex":"0x0","removed":false}]`,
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
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696334"],"data":"0x","blockNumber":"0x3e8","transactionHash":"0x21fd39694cbcc8cc5046b3b7d5200101edf9c85218da613a8851eb5e3d195241","transactionIndex":"0x0","blockHash":"0x8a4f480ed491ac2481361db69bfb3449e935deb316c6f59db5f991e9c94120b0","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(int64(rpc.LatestBlockNumber), 1000, nil, nil, 0),
			want: `[{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696334"],"data":"0x","blockNumber":"0x3e8","transactionHash":"0x21fd39694cbcc8cc5046b3b7d5200101edf9c85218da613a8851eb5e3d195241","transactionIndex":"0x0","blockHash":"0x8a4f480ed491ac2481361db69bfb3449e935deb316c6f59db5f991e9c94120b0","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(int64(rpc.FinalizedBlockNumber), int64(rpc.LatestBlockNumber), nil, nil, 0),
			want: `[{"address":"0xff00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696333"],"data":"0x","blockNumber":"0x3e7","transactionHash":"0x7c42465b2bd34fb8e87bab0001ab97c47b6d57c65f17efe43e81461fef2f05a4","transactionIndex":"0x0","blockHash":"0x36361e44c70d71b8c50ec1fc2601a67dd235d02b31843ce6bfb50bc2dc62124c","logIndex":"0x0","removed":false},{"address":"0xfe00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696334"],"data":"0x","blockNumber":"0x3e8","transactionHash":"0x21fd39694cbcc8cc5046b3b7d5200101edf9c85218da613a8851eb5e3d195241","transactionIndex":"0x0","blockHash":"0x8a4f480ed491ac2481361db69bfb3449e935deb316c6f59db5f991e9c94120b0","logIndex":"0x0","removed":false}]`,
		},
		{
			f:    sys.NewRangeFilter(int64(rpc.FinalizedBlockNumber), int64(rpc.FinalizedBlockNumber), nil, nil, 0),
			want: `[{"address":"0xff00000000000000000000000000000000000000","topics":["0x0000000000000000000000000000000000000000000000000000746f70696333"],"data":"0x","blockNumber":"0x3e7","transactionHash":"0x7c42465b2bd34fb8e87bab0001ab97c47b6d57c65f17efe43e81461fef2f05a4","transactionIndex":"0x0","blockHash":"0x36361e44c70d71b8c50ec1fc2601a67dd235d02b31843ce6bfb50bc2dc62124c","logIndex":"0x0","removed":false}]`,
		},
		{
			f:   sys.NewRangeFilter(int64(rpc.LatestBlockNumber), int64(rpc.FinalizedBlockNumber), nil, nil, 0),
			err: errInvalidBlockRange.Error(),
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
		if err != context.DeadlineExceeded {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})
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
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 1000, func(i int, gen *core.BlockGen) {})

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
		addresses       = []common.Address{{}}
	)

	expEvent := func(expEvent int, expFirst, expAfterLast uint64) {
		exp := rangeLogsTestEvent{expEvent, common.NewRange[uint64](expFirst, expAfterLast-expFirst)}
		event++
		ev := <-filter.rangeLogsTestHook
		if ev != exp {
			t.Fatalf("Test case #%d: wrong test event #%d received (got %v, expected %v)", testCase, event, ev, exp)
		}
	}

	newFilter := func(begin, end int64) {
		testCase++
		event = 0
		filter = sys.NewRangeFilter(begin, end, addresses, nil, 0)
		filter.rangeLogsTestHook = make(chan rangeLogsTestEvent)
		go func(filter *Filter) {
			filter.Logs(context.Background())
			// ensure that filter will not be blocked if we exit early
			for range filter.rangeLogsTestHook {
			}
		}(filter)
	}

	updateHead := func() {
		head := bc.CurrentBlock()
		backend.fm.SetTarget(filtermaps.NewChainView(backend, head.Number.Uint64(), head.Hash()), 0, 0)
		backend.fm.WaitIdle()
	}

	// XDC's BlockChain has no SetCanonical; rewind the head and restore the
	// canonical hashes above it so chain views created before the switch stay
	// resolvable, as with an in-place canonical switch.
	setCanonical := func(block *types.Block) {
		oldHead := bc.CurrentBlock().Number.Uint64()
		if err := bc.SetHead(block.NumberU64()); err != nil {
			t.Fatal(err)
		}
		for n := block.NumberU64() + 1; n <= oldHead; n++ {
			rawdb.WriteCanonicalHash(db, chain[n-1].Hash(), n)
		}
	}

	// test case #1
	newFilter(300, 500)
	expEvent(rangeLogsTestIndexed, 401, 501)
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 401, 601)
	expEvent(rangeLogsTestResults, 401, 501)
	expEvent(rangeLogsTestUnindexed, 300, 401)
	if _, err := bc.InsertChain(chain[600:700]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestResults, 300, 501)
	expEvent(rangeLogsTestDone, 0, 0)

	// test case #2
	newFilter(400, int64(rpc.LatestBlockNumber))
	expEvent(rangeLogsTestIndexed, 501, 701)
	if _, err := bc.InsertChain(chain[700:800]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 601, 699)
	expEvent(rangeLogsTestResults, 601, 699)
	expEvent(rangeLogsTestUnindexed, 400, 601)
	expEvent(rangeLogsTestResults, 400, 699)
	expEvent(rangeLogsTestIndexed, 699, 801)
	setCanonical(chain[749]) // set head to block 750
	updateHead()
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 601, 749)
	expEvent(rangeLogsTestResults, 400, 749)
	expEvent(rangeLogsTestIndexed, 749, 751)
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 551, 751)
	expEvent(rangeLogsTestResults, 400, 751)
	expEvent(rangeLogsTestDone, 0, 0)

	// test case #3
	newFilter(int64(rpc.LatestBlockNumber), int64(rpc.LatestBlockNumber))
	expEvent(rangeLogsTestIndexed, 750, 751)
	setCanonical(chain[739])
	updateHead()
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 551, 739)
	expEvent(rangeLogsTestResults, 0, 0)
	expEvent(rangeLogsTestIndexed, 740, 741)
	if _, err := bc.InsertChain(chain[740:750]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 551, 739)
	expEvent(rangeLogsTestResults, 0, 0)
	expEvent(rangeLogsTestIndexed, 750, 751)
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 551, 751)
	expEvent(rangeLogsTestResults, 750, 751)
	expEvent(rangeLogsTestDone, 0, 0)

	// test case #4
	setCanonical(chain[499])
	updateHead()
	newFilter(400, int64(rpc.LatestBlockNumber))
	expEvent(rangeLogsTestIndexed, 400, 501)
	if _, err := bc.InsertChain(chain[500:650]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 451, 499)
	expEvent(rangeLogsTestResults, 451, 499)
	expEvent(rangeLogsTestUnindexed, 400, 451)
	expEvent(rangeLogsTestResults, 400, 499)
	// indexed head extension seems possible
	expEvent(rangeLogsTestIndexed, 499, 651)
	// further head extension causes tail unindexing in searched range
	if _, err := bc.InsertChain(chain[650:750]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 551, 649)
	// tail trimmed to 551; cannot merge with existing results
	expEvent(rangeLogsTestResults, 551, 649)
	expEvent(rangeLogsTestUnindexed, 400, 551)
	expEvent(rangeLogsTestResults, 400, 649)
	expEvent(rangeLogsTestIndexed, 649, 751)
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 551, 751)
	expEvent(rangeLogsTestResults, 400, 751)
	expEvent(rangeLogsTestDone, 0, 0)

	// test case #5
	newFilter(400, int64(rpc.LatestBlockNumber))
	expEvent(rangeLogsTestIndexed, 551, 751)
	expEvent(rangeLogsTestSync, 0, 0)
	expEvent(rangeLogsTestSynced, 551, 751)
	expEvent(rangeLogsTestResults, 551, 751)
	expEvent(rangeLogsTestUnindexed, 400, 551)
	if _, err := bc.InsertChain(chain[750:1000]); err != nil {
		t.Fatal(err)
	}
	updateHead()
	expEvent(rangeLogsTestResults, 400, 751)
	// indexed tail already beyond results head; revert to unindexed head search
	expEvent(rangeLogsTestUnindexed, 751, 1001)
	setCanonical(chain[899])
	updateHead()
	expEvent(rangeLogsTestResults, 400, 1001)
	expEvent(rangeLogsTestReorg, 400, 901)
	expEvent(rangeLogsTestDone, 0, 0)
}

func TestRangeLimit(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	backend, sys := newTestFilterSystem(db, Config{})
	defer db.Close()

	gspec := &core.Genesis{
		Config:  params.TestChainConfig,
		Alloc:   types.GenesisAlloc{},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	_, err := gspec.Commit(db)
	if err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 10, func(i int, gen *core.BlockGen) {})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = bc.InsertChain(chain)
	if err != nil {
		t.Fatal(err)
	}
	backend.startFilterMaps(0, false, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	// Set rangeLimit to 5, but request a range of 9 (end - begin = 9, from 0 to 9)
	filter := sys.NewRangeFilter(0, 9, nil, nil, 5)
	_, err = filter.Logs(context.Background())
	if err == nil {
		t.Fatal("expected range limit error, got nil")
	}

	var re rpc.Error
	if errors.As(err, &re) {
		if re.ErrorCode() != -32602 {
			t.Fatalf("expected error code -32602, got %d", re.ErrorCode())
		}
		if re.Error() != "exceed maximum block range 5" {
			t.Fatalf("expected error message 'exceed maximum block range 5', got %q", re.Error())
		}
	} else {
		t.Fatalf("expected rpc error, got %v", err)
	}

	// latest resolves to the current head (10) before the range limit check
	if _, err := sys.NewRangeFilter(5, int64(rpc.LatestBlockNumber), nil, nil, 5).Logs(context.Background()); err != nil {
		t.Fatalf("expected range ending at head to pass the limit, got %v", err)
	}
	_, err = sys.NewRangeFilter(4, int64(rpc.LatestBlockNumber), nil, nil, 5).Logs(context.Background())
	if !errors.As(err, &re) || re.ErrorCode() != -32602 || re.Error() != "exceed maximum block range 5" {
		t.Fatalf("expected range limit rpc error for latest, got %v", err)
	}
}

type advancingRangeLimitBackend struct {
	*testBackend
	bc     *core.BlockChain
	blocks []*types.Block
	calls  int
}

func (b *advancingRangeLimitBackend) CurrentView() *filtermaps.ChainView {
	b.calls++
	if b.calls == 2 {
		if _, err := b.bc.InsertChain(b.blocks); err != nil {
			panic(err)
		}
	}
	return b.testBackend.CurrentView()
}

func TestRangeLimitHeadAdvance(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	backend, sys := newTestFilterSystem(db, Config{})
	defer db.Close()

	gspec := &core.Genesis{
		Config:  params.TestChainConfig,
		Alloc:   types.GenesisAlloc{},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	if _, err := gspec.Commit(db); err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 20, func(i int, gen *core.BlockGen) {})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	if _, err := bc.InsertChain(chain[:10]); err != nil {
		t.Fatal(err)
	}
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	orig := sys.backend
	sys.backend = &advancingRangeLimitBackend{testBackend: backend, bc: bc, blocks: chain[10:15]}
	defer func() { sys.backend = orig }()

	if _, err := sys.NewRangeFilter(5, int64(rpc.LatestBlockNumber), nil, nil, 5).Logs(context.Background()); err != nil {
		t.Fatalf("range ending at latest failed after head advanced: %v", err)
	}
}

func TestLatestFixedUpperHeadAdvance(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	backend, sys := newTestFilterSystem(db, Config{})
	defer db.Close()

	gspec := &core.Genesis{
		Config:  params.TestChainConfig,
		Alloc:   types.GenesisAlloc{},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	if _, err := gspec.Commit(db); err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 20, func(i int, gen *core.BlockGen) {})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	if _, err := bc.InsertChain(chain[:10]); err != nil {
		t.Fatal(err)
	}
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	orig := sys.backend
	sys.backend = &advancingRangeLimitBackend{testBackend: backend, bc: bc, blocks: chain[10:15]}
	defer func() { sys.backend = orig }()

	if _, err := sys.NewRangeFilter(int64(rpc.LatestBlockNumber), 10, nil, nil, 0).Logs(context.Background()); err != nil {
		t.Fatalf("latest..head failed after head advanced: %v", err)
	}
}

type syncCountingMatcher struct {
	filtermaps.MatcherBackend
	syncCalls *int
}

func (m *syncCountingMatcher) SyncLogIndex(ctx context.Context) (filtermaps.SyncRange, error) {
	*m.syncCalls++
	return m.MatcherBackend.SyncLogIndex(ctx)
}

type advancingRangeLimitEveryCallBackend struct {
	*testBackend
	bc     *core.BlockChain
	blocks []*types.Block
	next   int
	calls  int
}

func (b *advancingRangeLimitEveryCallBackend) CurrentView() *filtermaps.ChainView {
	b.calls++
	if b.calls > 1 && b.next < len(b.blocks) {
		if _, err := b.bc.InsertChain(b.blocks[b.next : b.next+1]); err != nil {
			panic(err)
		}
		b.next++
	}
	return b.testBackend.CurrentView()
}

func TestRangeLimitHeadAdvanceCapped(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	backend, sys := newTestFilterSystem(db, Config{})
	defer db.Close()

	gspec := &core.Genesis{
		Config:  params.TestChainConfig,
		Alloc:   types.GenesisAlloc{},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	if _, err := gspec.Commit(db); err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 20, func(i int, gen *core.BlockGen) {})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	if _, err := bc.InsertChain(chain[:10]); err != nil {
		t.Fatal(err)
	}
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	orig := sys.backend
	sys.backend = &advancingRangeLimitEveryCallBackend{testBackend: backend, bc: bc, blocks: chain[10:]}
	defer func() { sys.backend = orig }()

	filter := sys.NewRangeFilter(5, int64(rpc.LatestBlockNumber), nil, nil, 5)
	filter.rangeLogsTestHook = make(chan rangeLogsTestEvent)
	var maxSearchLast uint64
	hookDone := make(chan struct{})
	go func() {
		defer close(hookDone)
		for ev := range filter.rangeLogsTestHook {
			if (ev.event == rangeLogsTestIndexed || ev.event == rangeLogsTestUnindexed) && !ev.blocks.IsEmpty() {
				maxSearchLast = max(maxSearchLast, ev.blocks.Last())
			}
		}
	}()
	_, err = filter.Logs(context.Background())
	<-hookDone
	if err != nil {
		t.Fatalf("range ending at latest failed after head advanced: %v", err)
	}
	if maxSearchLast == 0 || maxSearchLast > 10 {
		t.Fatalf("searched up to block %d, want between 5 and 10", maxSearchLast)
	}
}

type matcherCountingBackend struct {
	*testBackend
	newMatcherCalls int
	syncCalls       *int
}

func (b *matcherCountingBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	b.newMatcherCalls++
	return &syncCountingMatcher{
		MatcherBackend: b.testBackend.NewMatcherBackend(),
		syncCalls:      b.syncCalls,
	}
}

func TestInvalidRangeRejectedBeforeSync(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	backend, sys := newTestFilterSystem(db, Config{})
	defer db.Close()

	gspec := &core.Genesis{
		Config:  params.TestChainConfig,
		Alloc:   types.GenesisAlloc{},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	if _, err := gspec.Commit(db); err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 10, func(i int, gen *core.BlockGen) {})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	if _, err := bc.InsertChain(chain); err != nil {
		t.Fatal(err)
	}
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	syncCalls := 0
	wrapped := &matcherCountingBackend{testBackend: backend, syncCalls: &syncCalls}
	orig := sys.backend
	sys.backend = wrapped
	defer func() { sys.backend = orig }()

	if _, err := sys.NewRangeFilter(10, 5, nil, nil, 0).Logs(context.Background()); !errors.Is(err, errInvalidBlockRange) {
		t.Fatalf("expected errInvalidBlockRange for explicit inverted range, got %v", err)
	}
	if wrapped.newMatcherCalls != 0 || syncCalls != 0 {
		t.Fatalf("explicit inverted range reached matcher (new=%d sync=%d)", wrapped.newMatcherCalls, syncCalls)
	}

	api := NewFilterAPI(sys)
	defer api.events.unsubscribeAll()
	crit := FilterCriteria{
		FromBlock: big.NewInt(int64(rpc.LatestBlockNumber)),
		ToBlock:   big.NewInt(5),
	}
	if _, err := api.GetLogs(context.Background(), crit); !errors.Is(err, errInvalidBlockRange) {
		t.Fatalf("expected errInvalidBlockRange for latest..5, got %v", err)
	}
	if syncCalls != 0 {
		t.Fatalf("SyncLogIndex called %d times before resolving latest..5", syncCalls)
	}

	if _, err := sys.NewRangeFilter(int64(rpc.LatestBlockNumber), 10, nil, nil, 0).Logs(context.Background()); err != nil {
		t.Fatalf("latest..head should remain valid, got %v", err)
	}
}

type rewindCurrentViewBackend struct {
	*testBackend
	bc    *core.BlockChain
	calls int
}

func (b *rewindCurrentViewBackend) CurrentView() *filtermaps.ChainView {
	b.calls++
	view := b.testBackend.CurrentView()
	if b.calls == 2 {
		if err := b.bc.SetHead(5); err != nil {
			panic(err)
		}
	}
	return view
}

func TestRangeLogsRefreshViewAfterRewind(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  int64
	}{
		{"fixed", 4},
		{"latest", int64(rpc.LatestBlockNumber)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			backend, sys := newTestFilterSystem(db, Config{})
			defer db.Close()

			gspec := &core.Genesis{
				Config:  params.TestChainConfig,
				Alloc:   types.GenesisAlloc{},
				BaseFee: big.NewInt(params.InitialBaseFee),
			}
			if _, err := gspec.Commit(db); err != nil {
				t.Fatal(err)
			}
			chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 10, func(i int, gen *core.BlockGen) {})
			bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer bc.Stop()
			if _, err := bc.InsertChain(chain); err != nil {
				t.Fatal(err)
			}
			backend.startFilterMaps(0, true, filtermaps.DefaultParams)
			defer backend.stopFilterMaps()

			wrapped := &rewindCurrentViewBackend{testBackend: backend, bc: bc}
			orig := sys.backend
			sys.backend = wrapped
			defer func() { sys.backend = orig }()

			if _, err := sys.NewRangeFilter(2, tc.end, nil, nil, 0).Logs(context.Background()); err != nil {
				t.Fatalf("range below rewind head failed: %v", err)
			}
			if wrapped.calls < 3 {
				t.Fatalf("view not refreshed after invalid saved view (calls=%d)", wrapped.calls)
			}
		})
	}
}

func TestRangeLogsHeaderNotFoundUnchangedView(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	backend, sys := newTestFilterSystem(db, Config{})
	defer db.Close()

	gspec := &core.Genesis{
		Config:  params.TestChainConfig,
		Alloc:   types.GenesisAlloc{},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	if _, err := gspec.Commit(db); err != nil {
		t.Fatal(err)
	}
	chain, _ := core.GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), db, 10, func(i int, gen *core.BlockGen) {})
	bc, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	if _, err := bc.InsertChain(chain); err != nil {
		t.Fatal(err)
	}
	rawdb.DeleteHeader(db, chain[1].Hash(), 2)
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	_, err = sys.NewRangeFilter(2, 4, nil, nil, 0).Logs(context.Background())
	if !errors.Is(err, errHeaderNotFound) {
		t.Fatalf("expected %v for missing header under unchanged view, got %v", errHeaderNotFound, err)
	}
}

func newRawLogTestChain(t *testing.T, blocks, logBlock int, addr common.Address) (ethdb.Database, *testBackend, *FilterSystem) {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	backend, sys := newTestFilterSystem(db, Config{})
	gspec := &core.Genesis{
		Config:  params.TestChainConfig,
		Alloc:   types.GenesisAlloc{},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	_, chain, receipts := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), blocks, func(i int, gen *core.BlockGen) {
		if i+1 != logBlock {
			return
		}
		gen.AddUncheckedReceipt(makeReceipt(addr))
		gen.AddUncheckedTx(types.NewTransaction(uint64(i+1), common.HexToAddress("0x999"), big.NewInt(0), 21000, gen.BaseFee(), nil))
	})
	gspec.MustCommit(db)
	for i, block := range chain {
		rawdb.WriteBlock(db, block)
		rawdb.WriteCanonicalHash(db, block.Hash(), block.NumberU64())
		rawdb.WriteHeadBlockHash(db, block.Hash())
		rawdb.WriteReceipts(db, block.Hash(), block.NumberU64(), receipts[i])
	}
	return db, backend, sys
}

func TestRangeLogsBeforeStartingDisabledIndex(t *testing.T) {
	addr := common.BytesToAddress([]byte("log"))
	db, backend, sys := newRawLogTestChain(t, 10, 2, addr)
	defer db.Close()

	head := backend.CurrentBlock()
	view := filtermaps.NewChainView(backend, head.Number.Uint64(), head.Hash())
	fm, err := filtermaps.NewFilterMaps(db, view, 0, 0, filtermaps.DefaultParams, filtermaps.Config{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	backend.fm = fm
	defer fm.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	logs, err := sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), []common.Address{addr}, nil, 0).Logs(ctx)
	if err != nil {
		t.Fatalf("query before starting disabled index failed: %v", err)
	}
	if len(logs) != 1 || logs[0].Address != addr || logs[0].BlockNumber != 2 {
		t.Fatalf("unexpected logs: %v", logs)
	}
}

type resyncTestMatcher struct {
	syncRanges   []filtermaps.SyncRange
	syncCalls    int
	pointerCalls int
	pointerErr   error
	alwaysErr    bool
}

func (m *resyncTestMatcher) GetParams() *filtermaps.Params {
	return &filtermaps.DefaultParams
}

func (m *resyncTestMatcher) GetBlockLvPointer(ctx context.Context, blockNumber uint64) (uint64, error) {
	m.pointerCalls++
	if m.pointerCalls > 10 {
		return 0, errors.New("indexed error retry loop")
	}
	if m.pointerErr != nil && (m.alwaysErr || m.pointerCalls == 1) {
		return 0, m.pointerErr
	}
	return 0, nil
}

func (m *resyncTestMatcher) GetFilterMapRows(ctx context.Context, mapIndices []uint32, rowIndex uint32, baseLayerOnly bool) ([]filtermaps.FilterRow, error) {
	return nil, nil
}

func (m *resyncTestMatcher) GetLogByLvIndex(ctx context.Context, lvIndex uint64) (*types.Log, error) {
	return nil, nil
}

func (m *resyncTestMatcher) SyncLogIndex(ctx context.Context) (filtermaps.SyncRange, error) {
	idx := m.syncCalls
	if idx >= len(m.syncRanges) {
		idx = len(m.syncRanges) - 1
	}
	m.syncCalls++
	return m.syncRanges[idx], nil
}

func (m *resyncTestMatcher) Close() {}

type resyncTestBackend struct {
	*testBackend
	matcher *resyncTestMatcher
}

func (b *resyncTestBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	return b.matcher
}

func TestRangeLogsResyncAfterIndexedError(t *testing.T) {
	addr := common.BytesToAddress([]byte("log"))
	pointerErr := errors.New("block lv pointer not found")
	for _, tc := range []struct {
		name   string
		pruned bool
	}{
		{"coverage_changed", true},
		{"coverage_unchanged", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, backend, sys := newRawLogTestChain(t, 10, 2, addr)
			defer db.Close()

			view := backend.CurrentView()
			head := view.HeadNumber()
			initial := filtermaps.SyncRange{
				IndexedView:   view,
				ValidBlocks:   common.NewRange[uint64](0, head+1),
				IndexedBlocks: common.NewRange[uint64](0, head+1),
			}
			next := initial
			if tc.pruned {
				next.IndexedBlocks = common.NewRange[uint64](5, head+1-5)
				next.ValidBlocks = next.IndexedBlocks
			}
			matcher := &resyncTestMatcher{
				syncRanges: []filtermaps.SyncRange{initial, next},
				pointerErr: pointerErr,
			}
			wrapped := &resyncTestBackend{testBackend: backend, matcher: matcher}
			orig := sys.backend
			sys.backend = wrapped
			defer func() { sys.backend = orig }()

			logs, err := sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), []common.Address{addr}, nil, 0).Logs(context.Background())
			if tc.pruned {
				if err != nil {
					t.Fatalf("range query after pruning failed: %v", err)
				}
				if len(logs) != 1 || logs[0].BlockNumber != 2 {
					t.Fatalf("unexpected logs after pruning fallback: %v", logs)
				}
			} else if !errors.Is(err, pointerErr) {
				t.Fatalf("expected original indexed search error, got %v", err)
			}
			if matcher.syncCalls < 2 {
				t.Fatalf("SyncLogIndex calls = %d, want at least 2", matcher.syncCalls)
			}
		})
	}
	t.Run("head_advance_unchanged_coverage", func(t *testing.T) {
		db, backend, sys := newRawLogTestChain(t, 10, 2, addr)
		defer db.Close()

		view := backend.CurrentView()
		head := view.HeadNumber()
		initial := filtermaps.SyncRange{
			IndexedView:   view,
			ValidBlocks:   common.NewRange[uint64](0, head+1),
			IndexedBlocks: common.NewRange[uint64](0, head+1),
		}
		advanced := initial
		advanced.IndexedView = backend.CurrentView()
		advanced.IndexedBlocks = common.NewRange[uint64](0, head+2)
		matcher := &resyncTestMatcher{
			syncRanges: []filtermaps.SyncRange{initial, advanced},
			pointerErr: pointerErr,
			alwaysErr:  true,
		}
		wrapped := &resyncTestBackend{testBackend: backend, matcher: matcher}
		orig := sys.backend
		sys.backend = wrapped
		defer func() { sys.backend = orig }()

		_, err := sys.NewRangeFilter(0, int64(rpc.LatestBlockNumber), []common.Address{addr}, nil, 0).Logs(context.Background())
		if !errors.Is(err, pointerErr) {
			t.Fatalf("expected original indexed search error, got %v", err)
		}
		if matcher.syncCalls != 2 {
			t.Fatalf("SyncLogIndex calls = %d, want 2", matcher.syncCalls)
		}
		if matcher.pointerCalls != 1 {
			t.Fatalf("GetBlockLvPointer calls = %d, want 1", matcher.pointerCalls)
		}
	})
}
