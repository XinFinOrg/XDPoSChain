// Copyright 2019 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

// Package utils contains internal helper functions for go-ethereum commands.
package utils

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/node"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/urfave/cli/v2"
)

// Test_SplitTagsFlag tests split tags flag.
func Test_SplitTagsFlag(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args string
		want map[string]string
	}{
		{
			"2 tags case",
			"host=localhost,bzzkey=123",
			map[string]string{
				"host":   "localhost",
				"bzzkey": "123",
			},
		},
		{
			"1 tag case",
			"host=localhost123",
			map[string]string{
				"host": "localhost123",
			},
		},
		{
			"empty case",
			"",
			map[string]string{},
		},
		{
			"garbage",
			"smth=smthelse=123",
			map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := SplitTagsFlag(tt.args); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitTagsFlag() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestWalkMatch tests walk match.
func TestWalkMatch(t *testing.T) {
	type args struct {
		root    string
		pattern string
	}
	test1Dir := t.TempDir()
	test2Dir := t.TempDir()

	err := os.WriteFile(filepath.Join(test1Dir, "test1.ldb"), []byte("hello"), os.ModePerm)
	if err != nil {
		log.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(test2Dir, "test2.abc"), []byte("hello"), os.ModePerm)
	if err != nil {
		log.Fatal(err)
	}

	tests := []struct {
		name    string
		args    args
		want    []string
		wantErr bool
	}{
		{
			"match test",
			args{
				root:    test1Dir,
				pattern: "*ldb",
			},
			[]string{filepath.Join(test1Dir, "test1.ldb")},
			false,
		},
		{
			"mismatch test",
			args{
				root:    test2Dir,
				pattern: "*ldb",
			},
			[]string{},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := WalkMatch(tt.args.root, tt.args.pattern)
			if (err != nil) != tt.wantErr {
				t.Errorf("WalkMatch() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("WalkMatch() got = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestMakeChainWriteModePassesCompatRewindToCore tests make chain write mode passes compat rewind to core.
func TestMakeChainWriteModePassesCompatRewindToCore(t *testing.T) {
	stack, err := node.New(&node.Config{Name: "makechain-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("failed to create node: %v", err)
	}
	defer stack.Close()

	chainDb, err := stack.OpenDatabase("chaindata", 0, 0, "", false)
	if err != nil {
		t.Fatalf("failed to open chain database: %v", err)
	}

	genesis := core.DefaultTestnetGenesisBlock()
	genesisBlock := genesis.MustCommit(chainDb)
	storedCfg := params.TestnetChainConfig.Clone()
	storedCfg.BerlinBlock = big.NewInt(100)
	rawdb.WriteChainConfig(chainDb, genesisBlock.Hash(), storedCfg)

	head := types.NewBlockWithHeader(&types.Header{
		Number:     big.NewInt(101),
		ParentHash: genesisBlock.Hash(),
		Root:       genesisBlock.Root(),
		Time:       genesisBlock.Time() + 2,
		Difficulty: big.NewInt(1),
	})
	rawdb.WriteBlock(chainDb, head)
	rawdb.WriteCanonicalHash(chainDb, genesisBlock.Hash(), 0)
	rawdb.WriteCanonicalHash(chainDb, head.Hash(), head.NumberU64())
	rawdb.WriteHeadHeaderHash(chainDb, head.Hash())
	rawdb.WriteHeadBlockHash(chainDb, head.Hash())
	rawdb.WriteHeadFastBlockHash(chainDb, head.Hash())
	rawdb.WriteTd(chainDb, head.Hash(), head.NumberU64(), new(big.Int).Add(genesisBlock.Difficulty(), head.Difficulty()))

	resolvedCfg, _, compatErr, err := core.SetupGenesisBlock(chainDb, genesis)
	if err != nil {
		chainDb.Close()
		t.Fatalf("failed to prepare compat fixture: %v", err)
	}
	if compatErr == nil {
		chainDb.Close()
		t.Fatal("expected compatibility error")
	}
	if compatErr.RewindTo != 99 {
		chainDb.Close()
		t.Fatalf("unexpected rewind target: have %d want 99", compatErr.RewindTo)
	}
	if resolvedCfg == nil || resolvedCfg.BerlinBlock == nil || resolvedCfg.BerlinBlock.Cmp(params.TestnetChainConfig.BerlinBlock) != 0 {
		chainDb.Close()
		t.Fatalf("unexpected resolved config: have %v want %v", resolvedCfg, params.TestnetChainConfig)
	}
	if err := chainDb.Close(); err != nil {
		t.Fatalf("failed to close prepared chain database: %v", err)
	}

	ctx := newMakeChainTestCLIContext(t, map[string]string{
		TestnetFlag.Name:                   "true",
		GCModeFlag.Name:                    "full",
		ChainConfigMismatchPolicyFlag.Name: core.MismatchRewindAndUpdate.String(),
	})
	chain, reopenedDb := MakeChain(ctx, stack, false, "")
	defer chain.Stop()
	defer reopenedDb.Close()

	if got := chain.CurrentBlock().Number.Uint64(); got != 0 {
		t.Fatalf("unexpected head after MakeChain rewind: have %d want 0", got)
	}
	if got := chain.Config().BerlinBlock; got == nil || got.Cmp(params.TestnetChainConfig.BerlinBlock) != 0 {
		t.Fatalf("unexpected chain config after MakeChain: have %v want %v", got, params.TestnetChainConfig.BerlinBlock)
	}
	persistedCfg, err := rawdb.ReadChainConfig(reopenedDb, genesisBlock.Hash())
	if err != nil {
		t.Fatalf("failed to read persisted config: %v", err)
	}
	if persistedCfg.BerlinBlock == nil || persistedCfg.BerlinBlock.Cmp(params.TestnetChainConfig.BerlinBlock) != 0 {
		t.Fatalf("unexpected persisted berlin block: have %v want %v", persistedCfg.BerlinBlock, params.TestnetChainConfig.BerlinBlock)
	}
}

// TestMakeChainReadOnlyModeSurfacesCompatRewind tests make chain read only mode surfaces compat rewind.
func TestMakeChainReadOnlyModeSurfacesCompatRewind(t *testing.T) {
	stack, err := node.New(&node.Config{Name: "makechain-readonly-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("failed to create node: %v", err)
	}
	defer stack.Close()

	chainDb, err := stack.OpenDatabase("chaindata", 0, 0, "", false)
	if err != nil {
		t.Fatalf("failed to open chain database: %v", err)
	}

	genesis := core.DefaultTestnetGenesisBlock()
	genesisBlock := genesis.MustCommit(chainDb)
	storedCfg := params.TestnetChainConfig.Clone()
	storedCfg.BerlinBlock = big.NewInt(100)
	rawdb.WriteChainConfig(chainDb, genesisBlock.Hash(), storedCfg)

	head := types.NewBlockWithHeader(&types.Header{
		Number:     big.NewInt(101),
		ParentHash: genesisBlock.Hash(),
		Root:       genesisBlock.Root(),
		Time:       genesisBlock.Time() + 2,
		Difficulty: big.NewInt(1),
	})
	rawdb.WriteBlock(chainDb, head)
	rawdb.WriteCanonicalHash(chainDb, genesisBlock.Hash(), 0)
	rawdb.WriteCanonicalHash(chainDb, head.Hash(), head.NumberU64())
	rawdb.WriteHeadHeaderHash(chainDb, head.Hash())
	rawdb.WriteHeadBlockHash(chainDb, head.Hash())
	rawdb.WriteHeadFastBlockHash(chainDb, head.Hash())
	rawdb.WriteTd(chainDb, head.Hash(), head.NumberU64(), new(big.Int).Add(genesisBlock.Difficulty(), head.Difficulty()))

	if err := chainDb.Close(); err != nil {
		t.Fatalf("failed to close prepared chain database: %v", err)
	}

	readonlyDb, err := stack.OpenDatabase("chaindata", 0, 0, "", true)
	if err != nil {
		t.Fatalf("failed to reopen chain database readonly: %v", err)
	}
	defer readonlyDb.Close()

	config, ghash, compatErr, err := core.LoadChainConfigWithCompat(readonlyDb, genesis)
	if err != nil {
		t.Fatalf("LoadChainConfigWithCompat failed: %v", err)
	}
	if compatErr == nil {
		t.Fatal("expected compatibility error")
	}

	chain, err := core.NewBlockChainReadOnlyResolved(readonlyDb, nil, genesis, ethash.NewFaker(), vm.Config{}, config, ghash, compatErr, core.MismatchRewindAndUpdate)
	if chain != nil {
		chain.Stop()
		t.Fatal("expected readonly blockchain open to fail")
	}
	if !errors.Is(err, core.ErrReadOnlyConfigRewind) {
		t.Fatalf("unexpected error: have %v want %v", err, core.ErrReadOnlyConfigRewind)
	}
}

func TestMakeChainReadOnlyModeFormatsCompatRewindForOperators(t *testing.T) {
	stack, err := node.New(&node.Config{Name: "makechain-readonly-fatal-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("failed to create node: %v", err)
	}
	defer stack.Close()

	chainDb, err := stack.OpenDatabase("chaindata", 0, 0, "", false)
	if err != nil {
		t.Fatalf("failed to open chain database: %v", err)
	}

	genesis := core.DefaultTestnetGenesisBlock()
	genesisBlock := genesis.MustCommit(chainDb)
	storedCfg := params.TestnetChainConfig.Clone()
	storedCfg.BerlinBlock = big.NewInt(100)
	rawdb.WriteChainConfig(chainDb, genesisBlock.Hash(), storedCfg)

	head := types.NewBlockWithHeader(&types.Header{
		Number:     big.NewInt(101),
		ParentHash: genesisBlock.Hash(),
		Root:       genesisBlock.Root(),
		Time:       genesisBlock.Time() + 2,
		Difficulty: big.NewInt(1),
	})
	rawdb.WriteBlock(chainDb, head)
	rawdb.WriteCanonicalHash(chainDb, genesisBlock.Hash(), 0)
	rawdb.WriteCanonicalHash(chainDb, head.Hash(), head.NumberU64())
	rawdb.WriteHeadHeaderHash(chainDb, head.Hash())
	rawdb.WriteHeadBlockHash(chainDb, head.Hash())
	rawdb.WriteHeadFastBlockHash(chainDb, head.Hash())
	rawdb.WriteTd(chainDb, head.Hash(), head.NumberU64(), new(big.Int).Add(genesisBlock.Difficulty(), head.Difficulty()))

	if err := chainDb.Close(); err != nil {
		t.Fatalf("failed to close prepared chain database: %v", err)
	}

	ctx := newMakeChainTestCLIContext(t, map[string]string{
		TestnetFlag.Name:                   "true",
		GCModeFlag.Name:                    "full",
		ChainConfigMismatchPolicyFlag.Name: core.MismatchRewindAndUpdate.String(),
	})

	const sentinel = "fatal called"
	var got string
	originalFatalf := makeChainFatalf
	makeChainFatalf = func(format string, args ...interface{}) {
		got = fmt.Sprintf(format, args...)
		panic(sentinel)
	}
	defer func() { makeChainFatalf = originalFatalf }()

	defer func() {
		if recovered := recover(); recovered != sentinel {
			t.Fatalf("expected sentinel panic, have %v", recovered)
		}
		want := "Can't open blockchain in readonly mode: the selected chain-config mismatch policy requires rewind. Reopen in writable mode, or use --chain-config-mismatch-policy=ignore-mismatch to avoid rewind in readonly mode."
		if got != want {
			t.Fatalf("unexpected fatal message: have %q want %q", got, want)
		}
	}()

	MakeChain(ctx, stack, true, "")
	t.Fatal("expected MakeChain to terminate via fatal hook")
}

// TestFormatBlockChainOpenErrorReadOnly tests format block chain open error read only.
func TestFormatBlockChainOpenErrorReadOnly(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "genesis recovery",
			err:  core.ErrReadOnlyGenesisStateRecovery,
			want: "Can't open blockchain in readonly mode: genesis state is missing and requires recovery. Reopen the database in writable mode to recover the missing genesis state, then retry.",
		},
		{
			name: "head repair",
			err:  core.ErrReadOnlyHeadStateRepair,
			want: "Can't open blockchain in readonly mode: the head state is missing or the head marker names no stored block, and the chain requires repair. Reopen the database in writable mode to repair it, then retry; a head marker that names no stored block resets the chain to genesis.",
		},
		{
			name: "bad hash rewind",
			err:  core.ErrReadOnlyBadHashRewind,
			want: "Can't open blockchain in readonly mode: the local chain contains a denylisted hash and requires rewind. Reopen the database in writable mode so the chain can rewind past the denylisted hash, then retry.",
		},
		{
			name: "config rewind",
			err:  core.ErrReadOnlyConfigRewind,
			want: "Can't open blockchain in readonly mode: the selected chain-config mismatch policy requires rewind. Reopen in writable mode, or use --chain-config-mismatch-policy=ignore-mismatch to avoid rewind in readonly mode.",
		},
		{
			name: "config update",
			err:  core.ErrReadOnlyConfigUpdate,
			want: "Can't open blockchain in readonly mode: the selected chain-config mismatch policy requires writing chain config. Reopen in writable mode, or use --chain-config-mismatch-policy=ignore-mismatch in readonly mode.",
		},
		{
			name: "config exit",
			err:  core.ErrConfigMismatchPolicyExit,
			want: "Can't open blockchain: " + ChainConfigMismatchPolicyExitHint,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := formatBlockChainOpenError(tt.err, true); got != tt.want {
				t.Fatalf("unexpected readonly error message: have %q want %q", got, tt.want)
			}
		})
	}

	if got := formatBlockChainOpenError(core.ErrReadOnlyGenesisStateRecovery, false); got != "Can't create BlockChain: readonly blockchain open requires genesis state recovery" {
		t.Fatalf("unexpected writable fallback message: %q", got)
	}

	wrappedUnavailable := fmt.Errorf("live blockchain tracer requires genesis alloc to be set: %w", core.ErrGenesisAllocUnavailable)
	if got := formatBlockChainOpenError(wrappedUnavailable, false); got != "Can't create BlockChain: "+core.GenesisAllocUnavailableRecoveryMessage {
		t.Fatalf("unexpected genesis alloc unavailable message: %q", got)
	}
}

// TestFormatChainConfigErrorInvalidEpochGap pins the operator hint added for a
// stored schedule outside 0 < gap < epoch: the bare error says what is wrong
// but not how to recover.
func TestFormatChainConfigErrorInvalidEpochGap(t *testing.T) {
	t.Parallel()

	err := fmt.Errorf("%w: XDPoS.Gap 0 designates no gap block inside XDPoS.Epoch 900 (want 1 <= Gap < Epoch)", core.ErrInvalidEpochGap)
	got := FormatChainConfigError(err)
	want := "invalid XDPoS schedule: XDPoS.Gap 0 designates no gap block inside XDPoS.Epoch 900 (want 1 <= Gap < Epoch).\n" + XDPoSScheduleRecoveryHint
	if got != want {
		t.Fatalf("unexpected message: have %q want %q", got, want)
	}
}

// TestFormatChainConfigErrorBaseFeeBurnDeclaration pins that a burn declaration
// error gets no legacy hydration hint. The error comes from the real params
// path, so rewording it fails here instead of silently invalidating the guard.
func TestFormatChainConfigErrorBaseFeeBurnDeclaration(t *testing.T) {
	t.Parallel()

	var cfg params.ChainConfig
	if err := json.Unmarshal([]byte(`{"chainId":9999,"tipBaseFeeBurnBlock":300}`), &cfg); err != nil {
		t.Fatalf("failed to decode config: %v", err)
	}
	err := cfg.CheckBaseFeeBurnConfigDeclaration()
	if err == nil {
		t.Fatal("expected a declaration error")
	}
	if !errors.Is(err, params.ErrMissingForkSwitch) {
		t.Fatalf("unexpected error: have %v want %v", err, params.ErrMissingForkSwitch)
	}
	if !errors.Is(err, params.ErrBaseFeeBurnScheduled) {
		t.Fatalf("declaration rejection must carry the burn sentinel: have %v", err)
	}
	if got, want := FormatChainConfigError(err), err.Error(); got != want {
		t.Fatalf("unexpected message: have %q want %q", got, want)
	}
}

func TestResolveChainConfigMismatchPolicyHonorsConfiguredWhenFlagNotSet(t *testing.T) {
	t.Parallel()

	set := flag.NewFlagSet("resolve-policy-test", flag.ContinueOnError)
	set.String(ChainConfigMismatchPolicyFlag.Name, core.DefaultChainConfigMismatchPolicy.String(), "")
	ctx := cli.NewContext(cli.NewApp(), set, nil)

	got, err := resolveChainConfigMismatchPolicy(ctx, core.MismatchIgnoreMismatch.String())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != core.MismatchIgnoreMismatch.String() {
		t.Fatalf("unexpected policy: have %q want %q", got, core.MismatchIgnoreMismatch.String())
	}
}

func TestResolveChainConfigMismatchPolicyFlagOverridesConfigured(t *testing.T) {
	t.Parallel()

	set := flag.NewFlagSet("resolve-policy-override-test", flag.ContinueOnError)
	set.String(ChainConfigMismatchPolicyFlag.Name, core.DefaultChainConfigMismatchPolicy.String(), "")
	if err := set.Set(ChainConfigMismatchPolicyFlag.Name, core.MismatchUpdateConfigOnly.String()); err != nil {
		t.Fatalf("failed to set policy flag: %v", err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)

	got, err := resolveChainConfigMismatchPolicy(ctx, core.MismatchIgnoreMismatch.String())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != core.MismatchUpdateConfigOnly.String() {
		t.Fatalf("unexpected policy: have %q want %q", got, core.MismatchUpdateConfigOnly.String())
	}
}

func TestResolveChainConfigMismatchPolicyRejectsInvalidConfiguredValue(t *testing.T) {
	t.Parallel()

	set := flag.NewFlagSet("resolve-policy-invalid-test", flag.ContinueOnError)
	set.String(ChainConfigMismatchPolicyFlag.Name, core.DefaultChainConfigMismatchPolicy.String(), "")
	ctx := cli.NewContext(cli.NewApp(), set, nil)

	_, err := resolveChainConfigMismatchPolicy(ctx, "not-a-policy")
	if err == nil {
		t.Fatal("expected error for invalid configured policy")
	}
	const want = "invalid ChainConfigMismatchPolicy in config"
	if !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSetBootstrapNodesV5UsesStrictEmptyDefaults(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]string
	}{
		{
			name:  "mainnet defaults",
			flags: map[string]string{},
		},
		{
			name: "testnet defaults",
			flags: map[string]string{
				TestnetFlag.Name: "true",
			},
		},
		{
			name: "devnet defaults",
			flags: map[string]string{
				DevnetFlag.Name: "true",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := flag.NewFlagSet("set-bootstrapnodesv5-test", flag.ContinueOnError)
			set.Bool(TestnetFlag.Name, false, "")
			set.Bool(DevnetFlag.Name, false, "")
			set.String(BootnodesFlag.Name, "", "")
			set.String(LegacyBootnodesV5Flag.Name, "", "")
			for name, value := range tt.flags {
				if err := set.Set(name, value); err != nil {
					t.Fatalf("failed to set flag %s: %v", name, err)
				}
			}

			ctx := cli.NewContext(cli.NewApp(), set, nil)
			cfg := new(p2p.Config)
			setBootstrapNodesV5(ctx, cfg)

			if len(cfg.BootstrapNodesV5) != 0 {
				t.Fatalf("expected empty v5 defaults, got %d entries", len(cfg.BootstrapNodesV5))
			}
		})
	}
}

// TestSetListenAddress pins the mapping from the listening-port flags to the
// TCP and UDP addresses of the p2p config.
func TestSetListenAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		flags    map[string]string
		wantTCP  string
		wantDisc string
	}{
		{
			name: "defaults leave both addresses unset",
		},
		{
			name:    "only the listening port is set",
			flags:   map[string]string{ListenPortFlag.Name: "30303"},
			wantTCP: ":30303",
		},
		{
			name:     "only the discovery port is set",
			flags:    map[string]string{DiscoveryPortFlag.Name: "30304"},
			wantDisc: ":30304",
		},
		{
			name: "both ports are set",
			flags: map[string]string{
				ListenPortFlag.Name:    "30303",
				DiscoveryPortFlag.Name: "30304",
			},
			wantTCP:  ":30303",
			wantDisc: ":30304",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := flag.NewFlagSet("set-listen-address-test", flag.ContinueOnError)
			set.Int(ListenPortFlag.Name, 0, "")
			set.Int(DiscoveryPortFlag.Name, 0, "")
			for name, value := range tt.flags {
				if err := set.Set(name, value); err != nil {
					t.Fatalf("failed to set flag %s: %v", name, err)
				}
			}

			cfg := new(p2p.Config)
			setListenAddress(cli.NewContext(cli.NewApp(), set, nil), cfg)

			if cfg.ListenAddr != tt.wantTCP {
				t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, tt.wantTCP)
			}
			if cfg.DiscAddr != tt.wantDisc {
				t.Errorf("DiscAddr = %q, want %q", cfg.DiscAddr, tt.wantDisc)
			}
		})
	}
}

// newMakeChainTestCLIContext builds a minimal CLI context for MakeChain tests.
func newMakeChainTestCLIContext(t *testing.T, values map[string]string) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet("make-chain-test", flag.ContinueOnError)
	set.Bool(TestnetFlag.Name, false, "")
	set.Bool(AllowBuiltInConfigOverrideFlag.Name, false, "")
	set.String(ChainConfigMismatchPolicyFlag.Name, core.DefaultChainConfigMismatchPolicy.String(), "")
	set.String(GCModeFlag.Name, "full", "")
	for name, value := range values {
		if err := set.Set(name, value); err != nil {
			t.Fatalf("failed to set flag %s: %v", name, err)
		}
	}
	return cli.NewContext(cli.NewApp(), set, nil)
}

// newCacheConfigTestCLIContext builds a minimal CLI context carrying the cache
// and GC mode flags consumed by makeCacheConfig.
func newCacheConfigTestCLIContext(t *testing.T, values map[string]string) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet("cache-config-test", flag.ContinueOnError)
	set.Int(CacheFlag.Name, CacheFlag.Value, "")
	set.Int(CacheTrieFlag.Name, CacheTrieFlag.Value, "")
	set.Int(CacheGCFlag.Name, CacheGCFlag.Value, "")
	set.String(GCModeFlag.Name, "full", "")
	set.Bool(CachePrefetchFlag.Name, false, "")
	set.Bool(CachePreimagesFlag.Name, false, "")
	for name, value := range values {
		if err := set.Set(name, value); err != nil {
			t.Fatalf("failed to set flag %s: %v", name, value)
		}
	}
	return cli.NewContext(cli.NewApp(), set, nil)
}

// TestMakeCacheConfigSplitsTrieCachesByFlag pins the flag to cache mapping of
// makeCacheConfig. --cache-trie must size the clean trie cache and --cache-gc
// the dirty one, exactly like SetEthConfig maps them: sizing the clean cache
// from --cache-gc made --cache-trie a silent no-op on the MakeChain path.
func TestMakeCacheConfigSplitsTrieCachesByFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		flags        map[string]string
		wantClean    int
		wantDirty    int
		wantDisabled bool
		wantPrefetch bool
	}{
		{
			name:      "no cache flags keeps the defaults",
			flags:     map[string]string{},
			wantClean: ethconfig.Defaults.TrieCleanCache,
			wantDirty: ethconfig.Defaults.TrieDirtyCache,
		},
		{
			name: "cache-trie sizes the clean cache and cache-gc the dirty one",
			flags: map[string]string{
				CacheFlag.Name:     "20088",
				CacheTrieFlag.Name: "20",
				CacheGCFlag.Name:   "5",
			},
			wantClean: 20088 * 20 / 100,
			wantDirty: 20088 * 5 / 100,
		},
		{
			name:      "cache-trie alone sizes the clean cache",
			flags:     map[string]string{CacheTrieFlag.Name: "20"},
			wantClean: CacheFlag.Value * 20 / 100,
			wantDirty: ethconfig.Defaults.TrieDirtyCache,
		},
		{
			name:      "cache-gc alone sizes the dirty cache",
			flags:     map[string]string{CacheGCFlag.Name: "5"},
			wantClean: ethconfig.Defaults.TrieCleanCache,
			wantDirty: CacheFlag.Value * 5 / 100,
		},
		{
			name:      "cache alone sizes both caches from the shared allowance",
			flags:     map[string]string{CacheFlag.Name: fmt.Sprintf("%d", CacheFlag.Value)},
			wantClean: CacheFlag.Value * CacheTrieFlag.Value / 100,
			wantDirty: CacheFlag.Value * CacheGCFlag.Value / 100,
		},
		{
			name: "archive mode disables the dirty cache and forces preimages",
			flags: map[string]string{
				GCModeFlag.Name: "archive",
			},
			wantClean:    ethconfig.Defaults.TrieCleanCache,
			wantDirty:    ethconfig.Defaults.TrieDirtyCache,
			wantDisabled: true,
		},
		{
			name: "cache-prefetch is carried into the cache config",
			flags: map[string]string{
				CachePrefetchFlag.Name: "true",
			},
			wantClean:    ethconfig.Defaults.TrieCleanCache,
			wantDirty:    ethconfig.Defaults.TrieDirtyCache,
			wantPrefetch: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cache := makeCacheConfig(newCacheConfigTestCLIContext(t, tt.flags))
			if cache.TrieCleanLimit != tt.wantClean {
				t.Errorf("TrieCleanLimit = %d, want %d", cache.TrieCleanLimit, tt.wantClean)
			}
			if cache.TrieDirtyLimit != tt.wantDirty {
				t.Errorf("TrieDirtyLimit = %d, want %d", cache.TrieDirtyLimit, tt.wantDirty)
			}
			if cache.TrieDirtyDisabled != tt.wantDisabled {
				t.Errorf("TrieDirtyDisabled = %v, want %v", cache.TrieDirtyDisabled, tt.wantDisabled)
			}
			if cache.TrieCleanPrefetch != tt.wantPrefetch {
				t.Errorf("TrieCleanPrefetch = %v, want %v", cache.TrieCleanPrefetch, tt.wantPrefetch)
			}
			if cache.TrieDirtyDisabled && !cache.Preimages {
				t.Error("archive mode must force preimage recording")
			}
		})
	}
}

// TestMakeCacheConfigRejectsInvalidGCMode checks that makeCacheConfig refuses
// GC modes other than 'full' and 'archive' through the fatal hook, like
// SetEthConfig does. It is not parallel because it swaps the package-level
// fatalf hook.
func TestMakeCacheConfigRejectsInvalidGCMode(t *testing.T) {
	const sentinel = "fatal called"
	var got string
	originalFatalf := makeChainFatalf
	makeChainFatalf = func(format string, args ...interface{}) {
		got = fmt.Sprintf(format, args...)
		panic(sentinel)
	}
	defer func() { makeChainFatalf = originalFatalf }()

	defer func() {
		if recovered := recover(); recovered != sentinel {
			t.Fatalf("expected sentinel panic, have %v", recovered)
		}
		want := "--gcmode must be either 'full' or 'archive'"
		if got != want {
			t.Fatalf("unexpected fatal message: have %q want %q", got, want)
		}
	}()

	makeCacheConfig(newCacheConfigTestCLIContext(t, map[string]string{GCModeFlag.Name: "bogus"}))
	t.Fatal("expected makeCacheConfig to terminate via fatal hook")
}

// TestRemoveDenylistedPeers checks that denylisted peers are dropped from the
// bootstrap, v5 bootstrap and static node lists.
func TestRemoveDenylistedPeers(t *testing.T) {
	t.Parallel()

	newNode := func() *enode.Node {
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("can't generate node key: %v", err)
		}
		return enode.NewV4(&key.PublicKey, net.IP{127, 0, 0, 1}, 30303, 30303)
	}
	var (
		boot1, boot2     = newNode(), newNode()
		bootv51, bootv52 = newNode(), newNode()
		static1, static2 = newNode(), newNode()
	)
	cfg := &p2p.Config{
		BootstrapNodes:   []*enode.Node{boot1, boot2},
		BootstrapNodesV5: []*enode.Node{bootv51, bootv52},
		StaticNodes:      []*enode.Node{static1, static2},
		DenyPeers: map[enode.ID]struct{}{
			boot1.ID():   {},
			bootv51.ID(): {},
			static1.ID(): {},
		},
	}
	removeDenylistedPeers(cfg)

	if len(cfg.BootstrapNodes) != 1 || cfg.BootstrapNodes[0].ID() != boot2.ID() {
		t.Fatalf("bootstrap nodes = %v, want only %v", cfg.BootstrapNodes, boot2.ID())
	}
	if len(cfg.BootstrapNodesV5) != 1 || cfg.BootstrapNodesV5[0].ID() != bootv52.ID() {
		t.Fatalf("v5 bootstrap nodes = %v, want only %v", cfg.BootstrapNodesV5, bootv52.ID())
	}
	if len(cfg.StaticNodes) != 1 || cfg.StaticNodes[0].ID() != static2.ID() {
		t.Fatalf("static nodes = %v, want only %v", cfg.StaticNodes, static2.ID())
	}

	// Without a denylist the configured nodes must be left untouched.
	cfg = &p2p.Config{
		BootstrapNodes:   []*enode.Node{boot1},
		BootstrapNodesV5: []*enode.Node{bootv51},
		StaticNodes:      []*enode.Node{static1},
	}
	removeDenylistedPeers(cfg)
	if len(cfg.BootstrapNodes) != 1 || len(cfg.BootstrapNodesV5) != 1 || len(cfg.StaticNodes) != 1 {
		t.Fatalf("nodes dropped without denylist: bootstrap=%v bootstrap-v5=%v static=%v",
			cfg.BootstrapNodes, cfg.BootstrapNodesV5, cfg.StaticNodes)
	}
}

// cloneRPCFlag returns a shallow copy of the flag so parallel tests never write
// to the package level flag definitions when Apply runs.
func cloneRPCFlag(f cli.Flag) cli.Flag {
	switch v := f.(type) {
	case *cli.StringFlag:
		c := *v
		return &c
	case *cli.BoolFlag:
		c := *v
		return &c
	case *cli.IntFlag:
		c := *v
		return &c
	case *cli.DurationFlag:
		c := *v
		return &c
	}
	return f
}

// rpcTestFlags returns copies of the flag definitions consumed by setHTTP and
// setWS.
func rpcTestFlags() []cli.Flag {
	base := []cli.Flag{
		HTTPEnabledFlag, HTTPListenAddrFlag, HTTPPortFlag,
		HTTPCORSDomainFlag, HTTPApiFlag, HTTPVirtualHostsFlag,
		HTTPPathPrefixFlag, HTTPReadTimeoutFlag, HTTPReadHeaderTimeoutFlag,
		HTTPWriteTimeoutFlag, HTTPIdleTimeoutFlag,
		AuthListenFlag, AuthPortFlag, AuthVirtualHostsFlag,
		AllowUnprotectedTxsFlag, BatchRequestLimitFlag, BatchResponseMaxSizeFlag,
		WSEnabledFlag, WSListenAddrFlag, WSPortFlag, WSApiFlag,
		WSAllowedOriginsFlag, WSPathPrefixFlag,
	}
	out := make([]cli.Flag, len(base))
	for i, f := range base {
		out[i] = cloneRPCFlag(f)
	}
	return out
}

// newRPCFlagTestCLIContextWithFlags parses the values through urfave/cli so
// that alias normalization behaves exactly like the real command line. Tests
// using this helper must not call t.Parallel(): urfave/cli writes its package
// level HelpFlag/VersionFlag while the app runs, which the race detector
// reports when apps run concurrently.
func newRPCFlagTestCLIContextWithFlags(t *testing.T, flags []cli.Flag, values map[string]string) *cli.Context {
	t.Helper()

	args := []string{"rpc-flags-test"}
	for name, value := range values {
		args = append(args, "--"+name+"="+value)
	}
	var captured *cli.Context
	app := &cli.App{
		Name:  "rpc-flags-test",
		Flags: flags,
		Action: func(ctx *cli.Context) error {
			captured = ctx
			return nil
		},
	}
	if err := app.Run(args); err != nil {
		t.Fatalf("failed to parse %v: %v", args, err)
	}
	if captured == nil {
		t.Fatal("cli action was not invoked")
	}
	return captured
}

func newRPCFlagTestCLIContext(t *testing.T, values map[string]string) *cli.Context {
	t.Helper()
	return newRPCFlagTestCLIContextWithFlags(t, rpcTestFlags(), values)
}

// TestSetHTTPDefaultsAreLoopbackOnly pins the safe defaults of issue #2917:
// enabling HTTP without an address must listen on loopback only, with no CORS
// and with localhost as the only virtual host.
func TestSetHTTPDefaultsAreLoopbackOnly(t *testing.T) {
	cfg := node.DefaultConfig
	setHTTP(newRPCFlagTestCLIContext(t, map[string]string{HTTPEnabledFlag.Name: "true"}), &cfg)

	if cfg.HTTPHost != "127.0.0.1" {
		t.Errorf("HTTPHost = %q, want 127.0.0.1", cfg.HTTPHost)
	}
	if len(cfg.HTTPCors) != 0 {
		t.Errorf("HTTPCors = %v, want empty", cfg.HTTPCors)
	}
	if !reflect.DeepEqual(cfg.HTTPVirtualHosts, []string{"localhost"}) {
		t.Errorf("HTTPVirtualHosts = %v, want [localhost]", cfg.HTTPVirtualHosts)
	}
}

func TestSetWSDefaultsAreLoopbackOnly(t *testing.T) {
	cfg := node.DefaultConfig
	setWS(newRPCFlagTestCLIContext(t, map[string]string{WSEnabledFlag.Name: "true"}), &cfg)

	if cfg.WSHost != "127.0.0.1" {
		t.Errorf("WSHost = %q, want 127.0.0.1", cfg.WSHost)
	}
	if len(cfg.WSOrigins) != 0 {
		t.Errorf("WSOrigins = %v, want empty", cfg.WSOrigins)
	}
}

// TestSetHTTPDisabledLeavesConfigUntouched checks that leaving --http/--ws off
// does not inject the flag defaults into the node config (issue #2917 F2).
func TestSetHTTPDisabledLeavesConfigUntouched(t *testing.T) {
	cfg := node.DefaultConfig
	cfg.HTTPCors = []string{"keep.example"}
	cfg.WSOrigins = []string{"keep.example"}

	setHTTP(newRPCFlagTestCLIContext(t, nil), &cfg)
	setWS(newRPCFlagTestCLIContext(t, nil), &cfg)

	if cfg.HTTPHost != "" || cfg.WSHost != "" {
		t.Errorf("hosts after disabled RPC: http=%q ws=%q, want empty", cfg.HTTPHost, cfg.WSHost)
	}
	if !reflect.DeepEqual(cfg.HTTPCors, []string{"keep.example"}) {
		t.Errorf("HTTPCors = %v, want [keep.example]", cfg.HTTPCors)
	}
	if !reflect.DeepEqual(cfg.HTTPVirtualHosts, []string{"localhost"}) {
		t.Errorf("HTTPVirtualHosts = %v, want [localhost]", cfg.HTTPVirtualHosts)
	}
	if !reflect.DeepEqual(cfg.WSOrigins, []string{"keep.example"}) {
		t.Errorf("WSOrigins = %v, want [keep.example]", cfg.WSOrigins)
	}
}

// TestSetHTTPAliasesStillApply guards the legacy flag names that existing
// deployment scripts use.
func TestSetHTTPAliasesStillApply(t *testing.T) {
	cfg := node.DefaultConfig
	setHTTP(newRPCFlagTestCLIContext(t, map[string]string{
		HTTPEnabledFlag.Name: "true",
		"rpcaddr":            "10.1.2.3",
		"rpccorsdomain":      "app.example",
		"rpcvhosts":          "rpc.example",
	}), &cfg)

	if cfg.HTTPHost != "10.1.2.3" {
		t.Errorf("HTTPHost = %q, want 10.1.2.3", cfg.HTTPHost)
	}
	if !reflect.DeepEqual(cfg.HTTPCors, []string{"app.example"}) {
		t.Errorf("HTTPCors = %v, want [app.example]", cfg.HTTPCors)
	}
	if !reflect.DeepEqual(cfg.HTTPVirtualHosts, []string{"rpc.example"}) {
		t.Errorf("HTTPVirtualHosts = %v, want [rpc.example]", cfg.HTTPVirtualHosts)
	}

	cfg = node.DefaultConfig
	setWS(newRPCFlagTestCLIContext(t, map[string]string{
		WSEnabledFlag.Name: "true",
		"wsaddr":           "10.4.5.6",
		"wsorigins":        "https://app.example",
	}), &cfg)

	if cfg.WSHost != "10.4.5.6" {
		t.Errorf("WSHost = %q, want 10.4.5.6", cfg.WSHost)
	}
	if !reflect.DeepEqual(cfg.WSOrigins, []string{"https://app.example"}) {
		t.Errorf("WSOrigins = %v, want [https://app.example]", cfg.WSOrigins)
	}
}

// TestSetHTTPExplicitFlagsStillApply covers the opt-in snippet documented in
// docs/upgrade.md: the main flag names must override the safe defaults.
func TestSetHTTPExplicitFlagsStillApply(t *testing.T) {
	cfg := node.DefaultConfig
	setHTTP(newRPCFlagTestCLIContext(t, map[string]string{
		HTTPEnabledFlag.Name:      "true",
		HTTPListenAddrFlag.Name:   "0.0.0.0",
		HTTPCORSDomainFlag.Name:   "*",
		HTTPVirtualHostsFlag.Name: "*",
	}), &cfg)

	if cfg.HTTPHost != "0.0.0.0" {
		t.Errorf("HTTPHost = %q, want 0.0.0.0", cfg.HTTPHost)
	}
	if !reflect.DeepEqual(cfg.HTTPCors, []string{"*"}) {
		t.Errorf("HTTPCors = %v, want [*]", cfg.HTTPCors)
	}
	if !reflect.DeepEqual(cfg.HTTPVirtualHosts, []string{"*"}) {
		t.Errorf("HTTPVirtualHosts = %v, want [*]", cfg.HTTPVirtualHosts)
	}

	cfg = node.DefaultConfig
	setWS(newRPCFlagTestCLIContext(t, map[string]string{
		WSEnabledFlag.Name:        "true",
		WSListenAddrFlag.Name:     "0.0.0.0",
		WSAllowedOriginsFlag.Name: "*",
	}), &cfg)

	if cfg.WSHost != "0.0.0.0" {
		t.Errorf("WSHost = %q, want 0.0.0.0", cfg.WSHost)
	}
	if !reflect.DeepEqual(cfg.WSOrigins, []string{"*"}) {
		t.Errorf("WSOrigins = %v, want [*]", cfg.WSOrigins)
	}
}

// TestSetHTTPEnvVarsStillApply checks that XDC_* environment variables count as
// explicitly set values. Local flag copies carry the EnvVars so the package
// level flag definitions are not mutated.
func TestSetHTTPEnvVarsStillApply(t *testing.T) {
	t.Setenv("XDC_TEST_HTTP_ADDR", "10.9.9.9")
	t.Setenv("XDC_TEST_HTTP_CORSDOMAIN", "env.example")
	t.Setenv("XDC_TEST_HTTP_VHOSTS", "env.example")

	addr := *HTTPListenAddrFlag
	addr.EnvVars = []string{"XDC_TEST_HTTP_ADDR"}
	cors := *HTTPCORSDomainFlag
	cors.EnvVars = []string{"XDC_TEST_HTTP_CORSDOMAIN"}
	vhosts := *HTTPVirtualHostsFlag
	vhosts.EnvVars = []string{"XDC_TEST_HTTP_VHOSTS"}

	flags := rpcTestFlags()
	replaceFlag := func(target string, repl cli.Flag) {
		for i, f := range flags {
			for _, n := range f.Names() {
				if n == target {
					flags[i] = repl
					return
				}
			}
		}
	}
	replaceFlag(HTTPListenAddrFlag.Name, &addr)
	replaceFlag(HTTPCORSDomainFlag.Name, &cors)
	replaceFlag(HTTPVirtualHostsFlag.Name, &vhosts)

	cfg := node.DefaultConfig
	setHTTP(newRPCFlagTestCLIContextWithFlags(t, flags, map[string]string{HTTPEnabledFlag.Name: "true"}), &cfg)

	if cfg.HTTPHost != "10.9.9.9" {
		t.Errorf("HTTPHost = %q, want 10.9.9.9", cfg.HTTPHost)
	}
	if !reflect.DeepEqual(cfg.HTTPCors, []string{"env.example"}) {
		t.Errorf("HTTPCors = %v, want [env.example]", cfg.HTTPCors)
	}
	if !reflect.DeepEqual(cfg.HTTPVirtualHosts, []string{"env.example"}) {
		t.Errorf("HTTPVirtualHosts = %v, want [env.example]", cfg.HTTPVirtualHosts)
	}
}

// TestSetHTTPDoesNotOverrideTOML checks that values loaded from the config file
// survive when the corresponding flag is absent.
func TestSetHTTPDoesNotOverrideTOML(t *testing.T) {
	cfg := node.DefaultConfig
	cfg.HTTPHost = "10.0.0.1"
	cfg.HTTPCors = []string{"toml.example"}
	cfg.HTTPVirtualHosts = []string{"toml.example"}
	cfg.HTTPModules = []string{"tomlapi"}
	cfg.WSHost = "10.0.0.2"
	cfg.WSOrigins = []string{"toml.example"}
	cfg.WSModules = []string{"tomlapi"}

	ctx := newRPCFlagTestCLIContext(t, map[string]string{
		HTTPEnabledFlag.Name: "true",
		WSEnabledFlag.Name:   "true",
	})
	setHTTP(ctx, &cfg)
	setWS(ctx, &cfg)

	if cfg.HTTPHost != "10.0.0.1" {
		t.Errorf("HTTPHost = %q, want 10.0.0.1", cfg.HTTPHost)
	}
	if !reflect.DeepEqual(cfg.HTTPCors, []string{"toml.example"}) {
		t.Errorf("HTTPCors = %v, want [toml.example]", cfg.HTTPCors)
	}
	if !reflect.DeepEqual(cfg.HTTPVirtualHosts, []string{"toml.example"}) {
		t.Errorf("HTTPVirtualHosts = %v, want [toml.example]", cfg.HTTPVirtualHosts)
	}
	if !reflect.DeepEqual(cfg.HTTPModules, []string{"tomlapi"}) {
		t.Errorf("HTTPModules = %v, want [tomlapi]", cfg.HTTPModules)
	}
	if cfg.WSHost != "10.0.0.2" {
		t.Errorf("WSHost = %q, want 10.0.0.2", cfg.WSHost)
	}
	if !reflect.DeepEqual(cfg.WSOrigins, []string{"toml.example"}) {
		t.Errorf("WSOrigins = %v, want [toml.example]", cfg.WSOrigins)
	}
	if !reflect.DeepEqual(cfg.WSModules, []string{"tomlapi"}) {
		t.Errorf("WSModules = %v, want [tomlapi]", cfg.WSModules)
	}
}

// TestRPCFlagDefaultsAreLoopbackOnly pins the flag defaults shown by --help.
// It is the only test that catches a regression of the flag Value fields,
// because setHTTP/setWS ignore the defaults when no flag is given.
func TestRPCFlagDefaultsAreLoopbackOnly(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"http.addr default", HTTPListenAddrFlag.Value, rpcListenHost},
		{"http.corsdomain default", HTTPCORSDomainFlag.Value, ""},
		{"http.vhosts default", HTTPVirtualHostsFlag.Value, strings.Join(node.DefaultConfig.HTTPVirtualHosts, ",")},
		{"ws.addr default", WSListenAddrFlag.Value, rpcListenHost},
		{"ws.origins default", WSAllowedOriginsFlag.Value, ""},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %q, want %q", tt.name, tt.got, tt.want)
		}
	}
}

// TestSetHTTPOnlyStillStartsServer makes sure the loopback fallback really
// populates the host, because node.New only starts the servers when the host is
// non-empty.
func TestSetHTTPOnlyStillStartsServer(t *testing.T) {
	cfg := node.DefaultConfig
	setHTTP(newRPCFlagTestCLIContext(t, map[string]string{HTTPEnabledFlag.Name: "true"}), &cfg)
	setWS(newRPCFlagTestCLIContext(t, map[string]string{WSEnabledFlag.Name: "true"}), &cfg)

	if cfg.HTTPHost == "" {
		t.Error("HTTPHost is empty; the node would not start the HTTP server")
	}
	if cfg.WSHost == "" {
		t.Error("WSHost is empty; the node would not start the WS server")
	}
}
