package core

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestSetupGenesisHydratesNewFoundationWalletAddr checks that a mainnet or
// testnet database whose stored chain config predates newFoundationWalletAddr
// starts under the default mismatch policy and picks the address up from the
// bundled config, without scheduling the rotation.
func TestSetupGenesisHydratesNewFoundationWalletAddr(t *testing.T) {
	tests := []struct {
		name    string
		genesis *Genesis
		hash    common.Hash
		bundled *params.ChainConfig
	}{
		{name: "mainnet", genesis: DefaultGenesisBlock(), hash: params.MainnetGenesisHash, bundled: params.XDCMainnetChainConfig},
		{name: "testnet", genesis: DefaultTestnetGenesisBlock(), hash: params.TestnetGenesisHash, bundled: params.TestnetChainConfig},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.bundled.XDPoS.NewFoundationWalletAddr.IsZero() {
				t.Fatal("expected the bundled config to declare newFoundationWalletAddr")
			}
			db := rawdb.NewMemoryDatabase()
			genesisBlock := test.genesis.MustCommit(db)

			head := types.NewBlockWithHeader(&types.Header{
				Number:     big.NewInt(1),
				ParentHash: genesisBlock.Hash(),
			})
			rawdb.WriteBlock(db, head)
			rawdb.WriteCanonicalHash(db, head.Hash(), 1)
			rawdb.WriteHeadHeaderHash(db, head.Hash())
			rawdb.WriteHeadBlockHash(db, head.Hash())
			rawdb.WriteHeadFastBlockHash(db, head.Hash())

			storedCfg := test.bundled.Clone()
			storedCfg.XDPoS.NewFoundationWalletAddr = common.Address{}
			overwriteStoredChainConfig(t, db, test.hash, storedCfg)
			raw, err := db.Get(testConfigKey(test.hash))
			if err != nil {
				t.Fatalf("failed to read the stored chain config: %v", err)
			}
			if bytes.Contains(raw, []byte("newFoundationWalletAddr")) {
				t.Fatalf("expected the stored config to omit newFoundationWalletAddr, have %s", raw)
			}

			cfg, hash, compatErr, err := SetupGenesisBlockWithPolicy(db, nil, false, MismatchExit)
			if err != nil {
				t.Fatalf("SetupGenesisBlockWithPolicy failed: %v", err)
			}
			if compatErr != nil {
				t.Fatalf("unexpected compatibility error: %v", compatErr)
			}
			if hash != test.hash {
				t.Fatalf("unexpected hash: have %s want %s", hash.Hex(), test.hash.Hex())
			}
			if cfg.XDPoS.NewFoundationWalletAddr != test.bundled.XDPoS.NewFoundationWalletAddr {
				t.Fatalf("expected newFoundationWalletAddr %s, have %s", test.bundled.XDPoS.NewFoundationWalletAddr.Hex(), cfg.XDPoS.NewFoundationWalletAddr.Hex())
			}
			if cfg.TIPFoundationWalletBlock != nil {
				t.Fatalf("expected the rotation to stay unscheduled, have %v", cfg.TIPFoundationWalletBlock)
			}
			if got := cfg.FoundationWalletAddrAt(big.NewInt(1 << 62)); got != test.bundled.XDPoS.FoundationWalletAddr {
				t.Fatalf("expected rewards to keep paying %s, have %s", test.bundled.XDPoS.FoundationWalletAddr.Hex(), got.Hex())
			}
		})
	}
}
