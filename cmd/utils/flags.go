// Copyright 2015 The go-ethereum Authors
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
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	godebug "runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/XinFinOrg/XDPoSChain/XDCx"
	"github.com/XinFinOrg/XDPoSChain/XDCxlending"
	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/fdlimit"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/txpool/legacypool"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/eth/filters"
	"github.com/XinFinOrg/XDPoSChain/eth/gasprice"
	"github.com/XinFinOrg/XDPoSChain/eth/tracers"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/ethstats"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi"
	"github.com/XinFinOrg/XDPoSChain/internal/flags"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/metrics/exp"
	"github.com/XinFinOrg/XDPoSChain/metrics/influxdb"
	"github.com/XinFinOrg/XDPoSChain/miner"
	"github.com/XinFinOrg/XDPoSChain/node"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/nat"
	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
	pcsclite "github.com/gballet/go-libpcsclite"
	gopsutil "github.com/shirou/gopsutil/mem"
	"github.com/urfave/cli/v2"
)

// These are all the command line flags we support.
// If you add to this list, please remember to include the
// flag in the appropriate command definition.
//
// The flags are defined here so their names and help texts
// are the same for all commands.

var (
	// General settings
	DataDirFlag = &flags.DirectoryFlag{
		Name:     "datadir",
		Usage:    "Data directory for the databases and keystore",
		Value:    flags.DirectoryString(node.DefaultDataDir()),
		Category: flags.EthCategory,
	}
	AncientFlag = &flags.DirectoryFlag{
		Name:     "datadir.ancient",
		Usage:    "Root directory for ancient chain segments (default = inside chaindata)",
		Category: flags.EthCategory,
	}
	HistoryImmutabilityThresholdFlag = &cli.Uint64Flag{
		Name:     "history.immutabilitythreshold",
		Usage:    "Number of blocks after which chain data is moved to the ancient store (DEVELOPMENT ONLY - do not change on a production node)",
		Value:    params.DefaultFullImmutabilityThreshold,
		Hidden:   true,
		Category: flags.EthCategory,
	}
	HistoryModeFlag = &cli.StringFlag{
		Name:     "history.mode",
		Usage:    `Block history to keep ("full", "minimal"). Minimal prunes old block bodies and receipts, irreversibly for the datadir`,
		Value:    "full",
		Category: flags.EthCategory,
	}
	KeyStoreDirFlag = &flags.DirectoryFlag{
		Name:     "keystore",
		Usage:    "Directory for the keystore (default = inside the datadir)",
		Category: flags.AccountCategory,
	}
	USBFlag = &cli.BoolFlag{
		Name:     "usb",
		Usage:    "Enable monitoring and management of USB hardware wallets",
		Category: flags.AccountCategory,
	}
	SmartCardDaemonPathFlag = &cli.StringFlag{
		Name:     "pcscdpath",
		Usage:    "Path to the smartcard daemon (pcscd) socket file",
		Value:    pcsclite.PCSCDSockName,
		Category: flags.AccountCategory,
	}
	NetworkIdFlag = &cli.Uint64Flag{
		Name:     "networkid",
		Usage:    "Network identifier (integer, 89=XDPoSChain)",
		Value:    ethconfig.Defaults.NetworkId,
		Category: flags.EthCategory,
	}
	MainnetFlag = &cli.BoolFlag{
		Name:     "mainnet",
		Aliases:  []string{"xinfin"},
		Usage:    "XDC xinfin network",
		Category: flags.EthCategory,
	}
	TestnetFlag = &cli.BoolFlag{
		Name:     "testnet",
		Aliases:  []string{"apothem"},
		Usage:    "XDC apothem network",
		Category: flags.EthCategory,
	}
	DevnetFlag = &cli.BoolFlag{
		Name:     "devnet",
		Usage:    "XDC develop network",
		Category: flags.EthCategory,
	}
	AllowBuiltInConfigOverrideFlag = &cli.BoolFlag{
		Name:     "allow-builtin-config-override",
		Usage:    "Allow same-hash custom overrides on built-in IDs to use custom chain config (does not adopt an updated builtin config)",
		Category: flags.EthCategory,
	}
	ChainConfigMismatchPolicyFlag = &cli.StringFlag{
		Name:     "chain-config-mismatch-policy",
		Usage:    "Startup policy when chain config mismatches stored config: exit|rewind-and-update|update-config-only|ignore-mismatch (warning: update-config-only/ignore-mismatch may cause state/consensus divergence; expert use only)",
		Value:    core.DefaultChainConfigMismatchPolicy.String(),
		Category: flags.EthCategory,
	}

	// Dev mode
	DeveloperFlag = &cli.BoolFlag{
		Name:     "dev",
		Usage:    "Ephemeral proof-of-authority network with a pre-funded developer account, mining enabled",
		Category: flags.DevCategory,
	}
	DeveloperPeriodFlag = &cli.IntFlag{
		Name:     "dev-period",
		Aliases:  []string{"dev.period"},
		Usage:    "Block period to use in developer mode (0 = mine only if transaction pending)",
		Category: flags.DevCategory,
	}
	IdentityFlag = &cli.StringFlag{
		Name:     "identity",
		Usage:    "Custom node name",
		Category: flags.NetworkingCategory,
	}

	// Dump command options.
	IterativeOutputFlag = &cli.BoolFlag{
		Name:  "iterative",
		Usage: "Print streaming JSON iteratively, delimited by newlines",
		Value: true,
	}
	ExcludeStorageFlag = &cli.BoolFlag{
		Name:  "nostorage",
		Usage: "Exclude storage entries (save db lookups)",
	}
	IncludeIncompletesFlag = &cli.BoolFlag{
		Name:  "incompletes",
		Usage: "Include accounts for which we don't have the address (missing preimage)",
	}
	ExcludeCodeFlag = &cli.BoolFlag{
		Name:  "nocode",
		Usage: "Exclude contract code (save db lookups)",
	}
	StartKeyFlag = &cli.StringFlag{
		Name:  "start",
		Usage: "Start position. Either a hash or address",
		Value: "0x0000000000000000000000000000000000000000000000000000000000000000",
	}
	DumpLimitFlag = &cli.Uint64Flag{
		Name:  "limit",
		Usage: "Max number of elements (0 = no limit)",
		Value: 0,
	}

	SyncModeFlag = &cli.StringFlag{
		Name:     "syncmode",
		Usage:    `Blockchain sync mode ("fast" or "full")`,
		Value:    ethconfig.Defaults.SyncMode.String(),
		Category: flags.EthCategory,
	}
	FastSyncPivotNumberFlag = &cli.Uint64Flag{
		Name:     "fastsyncpivotnumber",
		Usage:    "Pivot block number for fast sync (0 = use default calculation)",
		Value:    0,
		Category: flags.EthCategory,
	}
	FastSyncPivotHashFlag = &cli.StringFlag{
		Name:     "fastsyncpivothash",
		Usage:    "Pivot block hash for fast sync verification (hex string, must be set if fastsyncpivotnumber is set)",
		Value:    "",
		Category: flags.EthCategory,
	}
	FastSyncPivotRootFlag = &cli.StringFlag{
		Name:     "fastsyncpivotroot",
		Usage:    "State root of pivot block for fast sync state download (hex string, zero = use latest.Root)",
		Value:    "",
		Category: flags.EthCategory,
	}
	GCModeFlag = &cli.StringFlag{
		Name:     "gcmode",
		Usage:    `Blockchain garbage collection mode ("full", "archive")`,
		Value:    "full",
		Category: flags.EthCategory,
	}
	LightKDFFlag = &cli.BoolFlag{
		Name:     "lightkdf",
		Usage:    "Reduce key-derivation RAM & CPU usage at some expense of KDF strength",
		Category: flags.AccountCategory,
	}

	// Transaction pool settings
	TxPoolNoLocalsFlag = &cli.BoolFlag{
		Name:     "txpool-nolocals",
		Aliases:  []string{"txpool.nolocals"},
		Usage:    "Disables price exemptions for locally submitted transactions",
		Category: flags.TxPoolCategory,
	}
	TxPoolJournalFlag = &cli.StringFlag{
		Name:     "txpool-journal",
		Aliases:  []string{"txpool.journal"},
		Usage:    "Disk journal for local transaction to survive node restarts",
		Value:    ethconfig.Defaults.TxPool.Journal,
		Category: flags.TxPoolCategory,
	}
	TxPoolRejournalFlag = &cli.DurationFlag{
		Name:     "txpool-rejournal",
		Aliases:  []string{"txpool.rejournal"},
		Usage:    "Time interval to regenerate the local transaction journal",
		Value:    ethconfig.Defaults.TxPool.Rejournal,
		Category: flags.TxPoolCategory,
	}
	TxPoolPriceLimitFlag = &cli.Uint64Flag{
		Name:     "txpool-pricelimit",
		Aliases:  []string{"txpool.pricelimit"},
		Usage:    "Minimum gas price tip to enforce for acceptance into the pool",
		Value:    ethconfig.Defaults.TxPool.PriceLimit,
		Category: flags.TxPoolCategory,
	}
	TxPoolPriceBumpFlag = &cli.Uint64Flag{
		Name:     "txpool-pricebump",
		Aliases:  []string{"txpool.pricebump"},
		Usage:    "Price bump percentage to replace an already existing transaction",
		Value:    ethconfig.Defaults.TxPool.PriceBump,
		Category: flags.TxPoolCategory,
	}
	TxPoolAccountSlotsFlag = &cli.Uint64Flag{
		Name:     "txpool-accountslots",
		Aliases:  []string{"txpool.accountslots"},
		Usage:    "Minimum number of executable transaction slots guaranteed per account",
		Value:    ethconfig.Defaults.TxPool.AccountSlots,
		Category: flags.TxPoolCategory,
	}
	TxPoolGlobalSlotsFlag = &cli.Uint64Flag{
		Name:     "txpool-globalslots",
		Aliases:  []string{"txpool.globalslots"},
		Usage:    "Maximum number of executable transaction slots for all accounts",
		Value:    ethconfig.Defaults.TxPool.GlobalSlots,
		Category: flags.TxPoolCategory,
	}
	TxPoolAccountQueueFlag = &cli.Uint64Flag{
		Name:     "txpool-accountqueue",
		Aliases:  []string{"txpool.accountqueue"},
		Usage:    "Maximum number of non-executable transaction slots permitted per account",
		Value:    ethconfig.Defaults.TxPool.AccountQueue,
		Category: flags.TxPoolCategory,
	}
	TxPoolGlobalQueueFlag = &cli.Uint64Flag{
		Name:     "txpool-globalqueue",
		Aliases:  []string{"txpool.globalqueue"},
		Usage:    "Maximum number of non-executable transaction slots for all accounts",
		Value:    ethconfig.Defaults.TxPool.GlobalQueue,
		Category: flags.TxPoolCategory,
	}
	TxPoolLifetimeFlag = &cli.DurationFlag{
		Name:     "txpool-lifetime",
		Aliases:  []string{"txpool.lifetime"},
		Usage:    "Maximum amount of time non-executable transaction are queued",
		Value:    ethconfig.Defaults.TxPool.Lifetime,
		Category: flags.TxPoolCategory,
	}

	// Performance tuning settings
	CacheFlag = &cli.IntFlag{
		Name:     "cache",
		Usage:    "Megabytes of memory allocated to internal caching",
		Value:    3072,
		Category: flags.PerfCategory,
	}
	CacheDatabaseFlag = &cli.IntFlag{
		Name:     "cache-database",
		Aliases:  []string{"cache.database"},
		Usage:    "Percentage of cache memory allowance to use for database io",
		Value:    17,
		Category: flags.PerfCategory,
	}
	CacheTrieFlag = &cli.IntFlag{
		Name:     "cache-trie",
		Aliases:  []string{"cache.trie"},
		Usage:    "Percentage of cache memory allowance to use for trie caching (default = 5% full mode, 30% archive mode)",
		Value:    5,
		Category: flags.PerfCategory,
	}
	CacheGCFlag = &cli.IntFlag{
		Name:     "cache-gc",
		Aliases:  []string{"cache.gc"},
		Usage:    "Percentage of cache memory allowance to use for trie pruning (default = 34% full mode, 0% archive mode)",
		Value:    34,
		Category: flags.PerfCategory,
	}
	CachePrefetchFlag = &cli.BoolFlag{
		Name:     "cache-prefetch",
		Usage:    "Enable heuristic state prefetch during block import",
		Category: flags.PerfCategory,
	}
	CachePreimagesFlag = &cli.BoolFlag{
		Name:     "cache-preimages",
		Usage:    "Enable recording the SHA3/keccak preimages of trie keys (default: true)",
		Value:    true,
		Category: flags.PerfCategory,
	}
	CacheLogSizeFlag = &cli.IntFlag{
		Name:     "cache-blocklogs",
		Aliases:  []string{"cache.blocklogs"},
		Usage:    "Size (in number of blocks) of the log cache for filtering",
		Value:    ethconfig.Defaults.FilterLogCacheSize,
		Category: flags.PerfCategory,
	}
	FDLimitFlag = &cli.IntFlag{
		Name:     "fdlimit",
		Usage:    "Raise the open file descriptor resource limit (default = system fd limit)",
		Category: flags.PerfCategory,
	}
	CryptoKZGFlag = &cli.StringFlag{
		Name:     "crypto-kzg",
		Usage:    "KZG library implementation to use; gokzg (recommended) or ckzg",
		Value:    "gokzg",
		Category: flags.PerfCategory,
	}

	// Miner settings
	MinerThreadsFlag = &cli.IntFlag{
		Name:     "miner-threads",
		Aliases:  []string{"minerthreads"},
		Usage:    "Number of CPU threads to use for mining",
		Value:    runtime.NumCPU(),
		Category: flags.MinerCategory,
	}
	MinerGasLimitFlag = &cli.Uint64Flag{
		Name:     "miner-gaslimit",
		Aliases:  []string{"targetgaslimit"},
		Usage:    "Target gas ceiling for mined blocks",
		Value:    ethconfig.Defaults.Miner.GasCeil,
		Category: flags.MinerCategory,
	}
	MinerGasPriceFlag = &flags.BigFlag{
		Name:     "miner-gasprice",
		Aliases:  []string{"gasprice"},
		Usage:    "Minimum gas price for mining a transaction",
		Value:    new(big.Int).Set(ethconfig.Defaults.Miner.GasPrice),
		Category: flags.MinerCategory,
	}
	MinerEtherbaseFlag = &cli.StringFlag{
		Name:     "miner-etherbase",
		Aliases:  []string{"etherbase"},
		Usage:    "Public address for block mining rewards (default = first account created)",
		Value:    "0x000000000000000000000000000000000000abcd",
		Category: flags.MinerCategory,
	}
	MinerExtraDataFlag = &cli.StringFlag{
		Name:     "miner-extradata",
		Aliases:  []string{"extradata"},
		Usage:    "Block extra data set by the miner (default = client version)",
		Category: flags.MinerCategory,
	}

	// Account settings
	UnlockedAccountFlag = &cli.StringFlag{
		Name:     "unlock",
		Usage:    "Comma separated list of accounts to unlock",
		Value:    "",
		Category: flags.AccountCategory,
	}
	PasswordFileFlag = &cli.StringFlag{
		Name:     "password",
		Usage:    "Password file to use for non-interactive password input",
		Value:    "",
		Category: flags.AccountCategory,
	}

	// EVM settings
	VMEnableDebugFlag = &cli.BoolFlag{
		Name:     "vmdebug",
		Usage:    "Record information useful for VM and contract debugging",
		Category: flags.VMCategory,
	}
	VMTraceFlag = &cli.StringFlag{
		Name:     "vmtrace",
		Usage:    "Name of tracer which should record internal VM operations (costly)",
		Category: flags.VMCategory,
	}
	VMTraceJsonConfigFlag = &cli.StringFlag{
		Name:     "vmtrace-config",
		Usage:    "Tracer configuration (JSON)",
		Value:    "{}",
		Category: flags.VMCategory,
	}

	// API options.
	RPCGlobalGasCapFlag = &cli.Uint64Flag{
		Name:     "rpc-gascap",
		Usage:    "Sets a cap on gas that can be used in eth_call/estimateGas (0=infinite)",
		Value:    ethconfig.Defaults.RPCGasCap,
		Category: flags.APICategory,
	}
	RPCGlobalEVMTimeoutFlag = &cli.DurationFlag{
		Name:     "rpc-evmtimeout",
		Usage:    "Sets a timeout used for eth_call (0=infinite)",
		Value:    ethconfig.Defaults.RPCEVMTimeout,
		Category: flags.APICategory,
	}
	RPCGlobalTxFeeCapFlag = &cli.Float64Flag{
		Name:     "rpc-txfeecap",
		Aliases:  []string{"rpc.txfeecap"},
		Usage:    "Sets a cap on transaction fee (in ether) that can be sent via the RPC APIs (0 = no cap)",
		Value:    ethconfig.Defaults.RPCTxFeeCap,
		Category: flags.APICategory,
	}
	RPCGlobalLogQueryLimit = &cli.IntFlag{
		Name:     "rpc-logquerylimit",
		Usage:    "Maximum number of alternative addresses or topics allowed per search position in eth_getLogs filter criteria (0 = no cap)",
		Value:    ethconfig.Defaults.LogQueryLimit,
		Category: flags.APICategory,
	}
	RPCGlobalRangeLimitFlag = &cli.Uint64Flag{
		Name:     "rpc-rangelimit",
		Usage:    "Maximum block range (end - begin) allowed for range queries (0 = unlimited)",
		Value:    ethconfig.Defaults.RangeLimit,
		Category: flags.APICategory,
	}
	// Authenticated RPC HTTP settings
	AuthListenFlag = &cli.StringFlag{
		Name:     "authrpc-addr",
		Usage:    "Listening address for authenticated APIs",
		Value:    node.DefaultConfig.AuthAddr,
		Category: flags.APICategory,
	}
	AuthPortFlag = &cli.IntFlag{
		Name:     "authrpc-port",
		Usage:    "Listening port for authenticated APIs",
		Value:    node.DefaultConfig.AuthPort,
		Category: flags.APICategory,
	}
	AuthVirtualHostsFlag = &cli.StringFlag{
		Name:     "authrpc-vhosts",
		Usage:    "Comma separated list of virtual hostnames from which to accept requests (server enforced). Accepts '*' wildcard.",
		Value:    strings.Join(node.DefaultConfig.AuthVirtualHosts, ","),
		Category: flags.APICategory,
	}
	JWTSecretFlag = &cli.StringFlag{
		Name:     "authrpc-jwtsecret",
		Usage:    "Path to a JWT secret to use for authenticated RPC endpoints",
		Category: flags.APICategory,
	}

	// Logging and debug settings
	EthStatsURLFlag = &cli.StringFlag{
		Name:     "ethstats",
		Usage:    "Reporting URL of a ethstats service (nodename:secret@host:port)",
		Category: flags.MetricsCategory,
	}
	NoCompactionFlag = &cli.BoolFlag{
		Name:     "nocompaction",
		Usage:    "Disables db compaction after import",
		Category: flags.LoggingCategory,
	}

	// RPC settings
	IPCDisabledFlag = &cli.BoolFlag{
		Name:     "ipcdisable",
		Usage:    "Disable the IPC-RPC server",
		Category: flags.APICategory,
	}
	IPCPathFlag = &flags.DirectoryFlag{
		Name:     "ipcpath",
		Usage:    "Filename for IPC socket/pipe within the datadir (explicit paths escape it)",
		Category: flags.APICategory,
	}
	HTTPEnabledFlag = &cli.BoolFlag{
		Name:     "http",
		Aliases:  []string{"rpc"},
		Usage:    "Enable the HTTP-RPC server",
		Value:    false,
		Category: flags.APICategory,
	}
	HTTPListenAddrFlag = &cli.StringFlag{
		Name:     "http-addr",
		Aliases:  []string{"rpcaddr"},
		Usage:    "HTTP-RPC server listening interface",
		Value:    "0.0.0.0",
		Category: flags.APICategory,
	}
	HTTPPortFlag = &cli.IntFlag{
		Name:     "http-port",
		Aliases:  []string{"rpcport"},
		Usage:    "HTTP-RPC server listening port",
		Value:    node.DefaultHTTPPort,
		Category: flags.APICategory,
	}
	HTTPCORSDomainFlag = &cli.StringFlag{
		Name:     "http-corsdomain",
		Aliases:  []string{"rpccorsdomain"},
		Usage:    "Comma separated list of domains from which to accept cross origin requests (browser enforced)",
		Value:    "*",
		Category: flags.APICategory,
	}
	HTTPVirtualHostsFlag = &cli.StringFlag{
		Name:     "http-vhosts",
		Aliases:  []string{"rpcvhosts"},
		Usage:    "Comma separated list of virtual hostnames from which to accept requests (server enforced). Accepts '*' wildcard.",
		Value:    "*",
		Category: flags.APICategory,
	}
	HTTPApiFlag = &cli.StringFlag{
		Name:     "http-api",
		Aliases:  []string{"rpcapi"},
		Usage:    "API's offered over the HTTP-RPC interface",
		Value:    "eth,net,txpool,web3,XDPoS",
		Category: flags.APICategory,
	}
	HTTPPathPrefixFlag = &cli.StringFlag{
		Name:     "http-rpcprefix",
		Usage:    "HTTP path prefix on which JSON-RPC is served. Use '/' to serve on all paths.",
		Value:    "",
		Category: flags.APICategory,
	}
	HTTPReadTimeoutFlag = &cli.DurationFlag{
		Name:     "http-readtimeout",
		Aliases:  []string{"rpcreadtimeout"},
		Usage:    "HTTP-RPC server read timeout",
		Value:    rpc.DefaultHTTPTimeouts.ReadTimeout,
		Category: flags.APICategory,
	}
	HTTPReadHeaderTimeoutFlag = &cli.DurationFlag{
		Name:     "http-readheadertimeout",
		Usage:    "HTTP-RPC server read timeout",
		Value:    rpc.DefaultHTTPTimeouts.ReadHeaderTimeout,
		Category: flags.APICategory,
	}
	HTTPWriteTimeoutFlag = &cli.DurationFlag{
		Name:     "http-writetimeout",
		Aliases:  []string{"rpcwritetimeout"},
		Usage:    "HTTP-RPC server write timeout",
		Value:    rpc.DefaultHTTPTimeouts.WriteTimeout,
		Category: flags.APICategory,
	}
	HTTPIdleTimeoutFlag = &cli.DurationFlag{
		Name:     "http-idletimeout",
		Aliases:  []string{"rpcidletimeout"},
		Usage:    "HTTP-RPC server idle timeout",
		Value:    rpc.DefaultHTTPTimeouts.IdleTimeout,
		Category: flags.APICategory,
	}
	WSEnabledFlag = &cli.BoolFlag{
		Name:     "ws",
		Usage:    "Enable the WS-RPC server",
		Value:    false,
		Category: flags.APICategory,
	}
	WSListenAddrFlag = &cli.StringFlag{
		Name:     "ws-addr",
		Aliases:  []string{"wsaddr"},
		Usage:    "WS-RPC server listening interface",
		Value:    "0.0.0.0",
		Category: flags.APICategory,
	}
	WSPortFlag = &cli.IntFlag{
		Name:     "ws-port",
		Aliases:  []string{"wsport"},
		Usage:    "WS-RPC server listening port",
		Value:    node.DefaultWSPort,
		Category: flags.APICategory,
	}
	WSApiFlag = &cli.StringFlag{
		Name:     "ws-api",
		Aliases:  []string{"wsapi"},
		Usage:    "API's offered over the WS-RPC interface",
		Value:    "eth,net,txpool,web3,XDPoS",
		Category: flags.APICategory,
	}
	WSAllowedOriginsFlag = &cli.StringFlag{
		Name:     "ws-origins",
		Aliases:  []string{"wsorigins"},
		Usage:    "Origins from which to accept websockets requests",
		Value:    "*",
		Category: flags.APICategory,
	}
	WSPathPrefixFlag = &cli.StringFlag{
		Name:     "ws-rpcprefix",
		Usage:    "HTTP path prefix on which JSON-RPC is served. Use '/' to serve on all paths.",
		Value:    "",
		Category: flags.APICategory,
	}
	ExecFlag = &cli.StringFlag{
		Name:     "exec",
		Usage:    "Execute JavaScript statement",
		Category: flags.APICategory,
	}
	PreloadJSFlag = &cli.StringFlag{
		Name:     "preload",
		Usage:    "Comma separated list of JavaScript files to preload into the console",
		Category: flags.APICategory,
	}
	AllowUnprotectedTxsFlag = &cli.BoolFlag{
		Name:     "rpc-allow-unprotected-txs",
		Usage:    "Allow for unprotected (non EIP155 signed) transactions to be submitted via RPC",
		Category: flags.APICategory,
	}
	BatchRequestLimitFlag = &cli.IntFlag{
		Name:     "rpc-batch-request-limit",
		Usage:    "Maximum number of requests in a batch",
		Value:    node.DefaultConfig.BatchRequestLimit,
		Category: flags.APICategory,
	}
	BatchResponseMaxSizeFlag = &cli.IntFlag{
		Name:     "rpc-batch-response-max-size",
		Usage:    "Maximum number of bytes returned from a batched call",
		Value:    node.DefaultConfig.BatchResponseMaxSize,
		Category: flags.APICategory,
	}

	// Network Settings
	MaxPeersFlag = &cli.IntFlag{
		Name:     "maxpeers",
		Usage:    "Maximum number of network peers (network disabled if set to 0)",
		Value:    node.DefaultConfig.P2P.MaxPeers,
		Category: flags.NetworkingCategory,
	}
	MaxPendingPeersFlag = &cli.IntFlag{
		Name:     "maxpendpeers",
		Usage:    "Maximum number of pending connection attempts (defaults used if set to 0)",
		Value:    node.DefaultConfig.P2P.MaxPendingPeers,
		Category: flags.NetworkingCategory,
	}
	ListenPortFlag = &cli.IntFlag{
		Name:     "port",
		Usage:    "Network listening port",
		Value:    30303,
		Category: flags.NetworkingCategory,
	}
	PeersAllowlistFlag = &cli.StringFlag{
		Name:     "peers-allowlist",
		Usage:    "Comma separated NodeID or enode URLs for peer allowlist (only connect to them)",
		Value:    "",
		Category: flags.NetworkingCategory,
	}
	PeersDenylistFlag = &cli.StringFlag{
		Name:     "peers-denylist",
		Usage:    "Comma separated NodeID or enode URLs for peer denylist (will not connect to them)",
		Value:    "",
		Category: flags.NetworkingCategory,
	}
	BootnodesFlag = &cli.StringFlag{
		Name:     "bootnodes",
		Usage:    "Comma separated enode URLs for P2P discovery bootstrap",
		Value:    "",
		Category: flags.NetworkingCategory,
	}
	NodeKeyFileFlag = &cli.StringFlag{
		Name:     "nodekey",
		Usage:    "P2P node key file",
		Category: flags.NetworkingCategory,
	}
	NodeKeyHexFlag = &cli.StringFlag{
		Name:     "nodekeyhex",
		Usage:    "P2P node key as hex (for testing)",
		Category: flags.NetworkingCategory,
	}
	NATFlag = &cli.StringFlag{
		Name:     "nat",
		Usage:    "NAT port mapping mechanism (any|none|upnp|pmp|extip:<IP>)",
		Value:    "any",
		Category: flags.NetworkingCategory,
	}
	NoDiscoverFlag = &cli.BoolFlag{
		Name:     "nodiscover",
		Usage:    "Disables the peer discovery mechanism (manual peer addition)",
		Category: flags.NetworkingCategory,
	}
	DiscoveryV5Flag = &cli.BoolFlag{
		Name:     "discovery-v5",
		Aliases:  []string{"discv5"},
		Usage:    "Enables the V5 discovery mechanism",
		Category: flags.NetworkingCategory,
		Value:    node.DefaultConfig.P2P.DiscoveryV5,
	}
	NetrestrictFlag = &cli.StringFlag{
		Name:     "netrestrict",
		Usage:    "Restricts network communication to the given IP networks (CIDR masks)",
		Category: flags.NetworkingCategory,
	}

	// Console
	JSpathFlag = &cli.StringFlag{
		Name:     "jspath",
		Usage:    "JavaScript root path for `loadScript`",
		Value:    ".",
		Category: flags.APICategory,
	}

	// Gas price oracle settings
	GpoBlocksFlag = &cli.IntFlag{
		Name:     "gpo-blocks",
		Aliases:  []string{"gpoblocks"},
		Usage:    "Number of recent blocks to check for gas prices",
		Value:    ethconfig.Defaults.GPO.Blocks,
		Category: flags.GasPriceCategory,
	}
	GpoPercentileFlag = &cli.IntFlag{
		Name:     "gpo-percentile",
		Aliases:  []string{"gpopercentile"},
		Usage:    "Suggested gas price is the given percentile of a set of recent transaction gas prices",
		Value:    ethconfig.Defaults.GPO.Percentile,
		Category: flags.GasPriceCategory,
	}
	GpoMaxGasPriceFlag = &cli.Int64Flag{
		Name:     "gpo-maxprice",
		Aliases:  []string{"gpo.maxprice"},
		Usage:    "Maximum gas price will be recommended by gpo",
		Value:    ethconfig.Defaults.GPO.MaxPrice.Int64(),
		Category: flags.GasPriceCategory,
	}
	GpoIgnoreGasPriceFlag = &cli.Int64Flag{
		Name:     "gpo-ignoreprice",
		Aliases:  []string{"gpo.ignoreprice"},
		Usage:    "Gas price below which gpo will ignore transactions",
		Value:    ethconfig.Defaults.GPO.IgnorePrice.Int64(),
		Category: flags.GasPriceCategory,
	}

	// Metrics flags
	MetricsEnabledFlag = &cli.BoolFlag{
		Name:     "metrics",
		Usage:    "Enable metrics collection and reporting",
		Category: flags.MetricsCategory,
	}
	// MetricsHTTPFlag defines the endpoint for a stand-alone metrics HTTP endpoint.
	// Since the pprof service enables sensitive/vulnerable behavior, this allows a user
	// to enable a public-OK metrics endpoint without having to worry about ALSO exposing
	// other profiling behavior or information.
	MetricsHTTPFlag = &cli.StringFlag{
		Name:     "metrics-addr",
		Aliases:  []string{"metrics.addr"},
		Usage:    "Enable stand-alone metrics HTTP server listening interface",
		Value:    metrics.DefaultConfig.HTTP,
		Category: flags.MetricsCategory,
	}
	MetricsPortFlag = &cli.IntFlag{
		Name:     "metrics-port",
		Aliases:  []string{"metrics.port"},
		Usage:    "Metrics HTTP server listening port",
		Value:    metrics.DefaultConfig.Port,
		Category: flags.MetricsCategory,
	}
	MetricsEnableInfluxDBFlag = &cli.BoolFlag{
		Name:     "metrics-influxdb",
		Usage:    "Enable metrics export/push to an external InfluxDB database",
		Category: flags.MetricsCategory,
	}
	MetricsInfluxDBEndpointFlag = &cli.StringFlag{
		Name:     "metrics-influxdb.endpoint",
		Usage:    "InfluxDB API endpoint to report metrics to",
		Value:    metrics.DefaultConfig.InfluxDBEndpoint,
		Category: flags.MetricsCategory,
	}
	MetricsInfluxDBDatabaseFlag = &cli.StringFlag{
		Name:     "metrics-influxdb.database",
		Usage:    "InfluxDB database name to push reported metrics to",
		Value:    metrics.DefaultConfig.InfluxDBDatabase,
		Category: flags.MetricsCategory,
	}
	MetricsInfluxDBUsernameFlag = &cli.StringFlag{
		Name:     "metrics-influxdb.username",
		Usage:    "Username to authorize access to the database",
		Value:    metrics.DefaultConfig.InfluxDBUsername,
		Category: flags.MetricsCategory,
	}
	MetricsInfluxDBPasswordFlag = &cli.StringFlag{
		Name:     "metrics-influxdb.password",
		Usage:    "Password to authorize access to the database",
		Value:    metrics.DefaultConfig.InfluxDBPassword,
		Category: flags.MetricsCategory,
	}
	// Tags are part of every measurement sent to InfluxDB. Queries on tags are faster in InfluxDB.
	// For example `host` tag could be used so that we can group all nodes and average a measurement
	// across all of them, but also so that we can select a specific node and inspect its measurements.
	// https://docs.influxdata.com/influxdb/v1.4/concepts/key_concepts/#tag-key
	MetricsInfluxDBTagsFlag = &cli.StringFlag{
		Name:     "metrics-influxdb.tags",
		Usage:    "Comma-separated InfluxDB tags (key/values) attached to all measurements",
		Value:    metrics.DefaultConfig.InfluxDBTags,
		Category: flags.MetricsCategory,
	}

	MetricsInfluxDBIntervalFlag = &cli.DurationFlag{
		Name:     "metrics-influxdb-interval",
		Usage:    "Interval between metrics reports to InfluxDB (with time unit, e.g. 10s)",
		Value:    metrics.DefaultConfig.InfluxDBInterval,
		Category: flags.MetricsCategory,
	}

	MetricsEnableInfluxDBV2Flag = &cli.BoolFlag{
		Name:     "metrics-influxdbv2",
		Usage:    "Enable metrics export/push to an external InfluxDB v2 database",
		Category: flags.MetricsCategory,
	}
	MetricsInfluxDBTokenFlag = &cli.StringFlag{
		Name:     "metrics-influxdb.token",
		Usage:    "Token to authorize access to the database (v2 only)",
		Value:    metrics.DefaultConfig.InfluxDBToken,
		Category: flags.MetricsCategory,
	}
	MetricsInfluxDBBucketFlag = &cli.StringFlag{
		Name:     "metrics-influxdb.bucket",
		Usage:    "InfluxDB bucket name to push reported metrics to (v2 only)",
		Value:    metrics.DefaultConfig.InfluxDBBucket,
		Category: flags.MetricsCategory,
	}
	MetricsInfluxDBOrganizationFlag = &cli.StringFlag{
		Name:     "metrics-influxdb.organization",
		Usage:    "InfluxDB organization name (v2 only)",
		Value:    metrics.DefaultConfig.InfluxDBOrganization,
		Category: flags.MetricsCategory,
	}

	// MISC settings
	DeleteAllBadBlocksFlag = &cli.BoolFlag{
		Name:     "delete-all-bad-blocks",
		Usage:    "Delete all bad blocks in the database",
		Category: flags.MiscCategory,
	}
	SetHeadFlag = &cli.StringFlag{
		Name:     "set-head",
		Usage:    "Rollback chain to a block number (decimal or 0x-prefixed hex), or to N blocks before the current head when negative (e.g. -1000)",
		Value:    "0",
		Category: flags.MiscCategory,
	}
	AnnounceTxsFlag = &cli.BoolFlag{
		Name:     "announce-txs",
		Usage:    "Always commit transactions",
		Value:    false,
		Category: flags.MiscCategory,
	}
	StoreRewardFlag = &cli.BoolFlag{
		Name:     "store-reward",
		Usage:    "Store reward to file",
		Value:    false,
		Category: flags.MiscCategory,
	}

	// XDC settings
	EnableXDCPrefixFlag = &cli.BoolFlag{
		Name:     "enable-xdc-prefix",
		Usage:    "Address use xdc-prefix (default = false)",
		Value:    false,
		Category: flags.XdcCategory,
	}
)

var (
	// NetworkFlags is the flag group of all built-in supported networks.
	NetworkFlags = []cli.Flag{
		MainnetFlag,
		TestnetFlag,
		DevnetFlag,
	}

	// DatabaseFlags is the flag group of all database flags.
	DatabaseFlags = []cli.Flag{
		DataDirFlag,
		AncientFlag,
		XDCXDataDirFlag,
	}
)

// MakeDataDir retrieves the currently requested data directory, terminating
// if none (or the empty string) is specified. If the node is starting a testnet,
// the a subdirectory of the specified datadir will be used.
func MakeDataDir(ctx *cli.Context) string {
	if path := ctx.String(DataDirFlag.Name); path != "" {
		if ctx.Bool(TestnetFlag.Name) {
			return filepath.Join(path, "testnet")
		}
		if ctx.Bool(DevnetFlag.Name) {
			return filepath.Join(path, "devnet")
		}
		return path
	}
	Fatalf("Cannot determine default data directory, please set manually (--datadir)")
	return ""
}

// setNodeKey creates a node key from set command line flags, either loading it
// from a file or as a specified hex value. If neither flags were provided, this
// method returns nil and an emphemeral key is to be generated.
func setNodeKey(ctx *cli.Context, cfg *p2p.Config) {
	var (
		hex  = ctx.String(NodeKeyHexFlag.Name)
		file = ctx.String(NodeKeyFileFlag.Name)
		key  *ecdsa.PrivateKey
		err  error
	)
	switch {
	case file != "" && hex != "":
		Fatalf("Options %q and %q are mutually exclusive", NodeKeyFileFlag.Name, NodeKeyHexFlag.Name)
	case file != "":
		if key, err = crypto.LoadECDSA(file); err != nil {
			Fatalf("Option %q: %v", NodeKeyFileFlag.Name, err)
		}
		cfg.PrivateKey = key
	case hex != "":
		if key, err = crypto.HexToECDSA(hex); err != nil {
			Fatalf("Option %q: %v", NodeKeyHexFlag.Name, err)
		}
		cfg.PrivateKey = key
	}
}

// setNodeUserIdent creates the user identifier from CLI flags.
func setNodeUserIdent(ctx *cli.Context, cfg *node.Config) {
	if identity := ctx.String(IdentityFlag.Name); len(identity) > 0 {
		cfg.UserIdent = identity
	}
}

func setAllowlistAndDenylistForPeers(ctx *cli.Context, cfg *p2p.Config) {
	flags.CheckExclusive(ctx, PeersAllowlistFlag, PeersDenylistFlag)

	// setup allowlist for peers
	if ctx.IsSet(PeersAllowlistFlag.Name) {
		urls := SplitAndTrim(ctx.String(PeersAllowlistFlag.Name))
		cfg.AllowPeers = make(map[enode.ID]struct{}, len(urls))
		for _, url := range urls {
			if url != "" {
				node1, err1 := enode.ParseID(url)
				if err1 == nil {
					cfg.AllowPeers[node1] = struct{}{}
					log.Info("Add peer to allowlist", "id", node1)
					continue
				}
				node2, err2 := enode.ParseV4(url)
				if err2 == nil {
					cfg.AllowPeers[node2.ID()] = struct{}{}
					log.Info("Add peer to allowlist", "enode", url, "id", node2.ID())
					continue
				}
				log.Crit("Invalid peer id for allowlist", "url", url, "err1", err1, "err2", err2)
			}
		}
	}

	// setup denylist for peers
	if ctx.IsSet(PeersDenylistFlag.Name) {
		urls := SplitAndTrim(ctx.String(PeersDenylistFlag.Name))
		cfg.DenyPeers = make(map[enode.ID]struct{}, len(urls))
		for _, url := range urls {
			if url != "" {
				node1, err1 := enode.ParseID(url)
				if err1 == nil {
					cfg.DenyPeers[node1] = struct{}{}
					log.Info("Add peer to denylist", "id", node1)
					continue
				}
				node2, err2 := enode.ParseV4(url)
				if err2 == nil {
					cfg.DenyPeers[node2.ID()] = struct{}{}
					log.Info("Add peer to denylist", "enode", url, "id", node2.ID())
					continue
				}
				log.Crit("Invalid peer id for denylist", "url", url, "err1", err1, "err2", err2)
			}
		}
	}
}

// removeDenylistedPeers removes bootstrap and static nodes which are in peers denylist
func removeDenylistedPeers(cfg *p2p.Config) {
	if len(cfg.DenyPeers) == 0 {
		return
	}
	cfg.BootstrapNodes = filterDenylistedNodes(cfg.DenyPeers, cfg.BootstrapNodes, "bootstrap")
	cfg.BootstrapNodesV5 = filterDenylistedNodes(cfg.DenyPeers, cfg.BootstrapNodesV5, "bootstrap-v5")
	cfg.StaticNodes = filterDenylistedNodes(cfg.DenyPeers, cfg.StaticNodes, "static")
}

// filterDenylistedNodes removes the nodes which are in peers denylist
func filterDenylistedNodes(denyPeers map[enode.ID]struct{}, nodes []*enode.Node, list string) []*enode.Node {
	filteredNodes := make([]*enode.Node, 0, len(nodes))
	for _, node := range nodes {
		if _, ok := denyPeers[node.ID()]; ok {
			log.Info("Remove denylisted peer", "list", list, "enode", node, "id", node.ID())
			continue
		}
		filteredNodes = append(filteredNodes, node)
	}
	return filteredNodes
}

// setBootstrapNodes creates a list of bootstrap nodes from the command line
// flags, reverting to pre-configured ones if none have been specified.
// Priority order for bootnodes configuration:
//
// 1. --bootnodes flag
// 2. Config file
// 3. Network preset flags (e.g. --holesky)
// 4. default to mainnet nodes
func setBootstrapNodes(ctx *cli.Context, cfg *p2p.Config) {
	urls := params.MainnetBootnodes
	if ctx.IsSet(BootnodesFlag.Name) {
		urls = SplitAndTrim(ctx.String(BootnodesFlag.Name))
	} else if ctx.IsSet(LegacyBootnodesV4Flag.Name) {
		urls = SplitAndTrim(ctx.String(LegacyBootnodesV4Flag.Name))
	} else {
		if cfg.BootstrapNodes != nil {
			return // Already set by config file, don't apply defaults.
		}
		switch {
		case ctx.Bool(TestnetFlag.Name):
			urls = params.TestnetBootnodes
		case ctx.Bool(DevnetFlag.Name):
			urls = params.DevnetBootnodes
		}
	}
	cfg.BootstrapNodes = mustParseBootnodes(urls)
}

func mustParseBootnodes(urls []string) []*enode.Node {
	nodes := make([]*enode.Node, 0, len(urls))
	for _, url := range urls {
		if url != "" {
			node, err := enode.Parse(enode.ValidSchemes, url)
			if err != nil {
				log.Crit("Bootstrap URL invalid", "enode", url, "err", err)
				return nil
			}
			nodes = append(nodes, node)
		}
	}
	return nodes
}

// setBootstrapNodesV5 creates a list of bootstrap nodes from the command line
// flags, reverting to pre-configured ones if none have been specified.
func setBootstrapNodesV5(ctx *cli.Context, cfg *p2p.Config) {
	urls := params.V5MainnetBootnodes
	if ctx.IsSet(BootnodesFlag.Name) {
		urls = SplitAndTrim(ctx.String(BootnodesFlag.Name))
	} else if ctx.IsSet(LegacyBootnodesV5Flag.Name) {
		urls = SplitAndTrim(ctx.String(LegacyBootnodesV5Flag.Name))
	} else {
		if cfg.BootstrapNodesV5 != nil {
			return // already set, don't apply defaults.
		}
		switch {
		case ctx.Bool(TestnetFlag.Name):
			urls = params.V5TestnetBootnodes
		case ctx.Bool(DevnetFlag.Name):
			urls = params.V5DevnetBootnodes
		}
	}

	cfg.BootstrapNodesV5 = make([]*enode.Node, 0, len(urls))
	for _, url := range urls {
		if url != "" {
			node, err := enode.Parse(enode.ValidSchemes, url)
			if err != nil {
				log.Error("Bootstrap URL invalid", "enode", url, "err", err)
				continue
			}
			cfg.BootstrapNodesV5 = append(cfg.BootstrapNodesV5, node)
		}
	}
}

// setListenAddress creates a TCP listening address string from set command
// line flags.
func setListenAddress(ctx *cli.Context, cfg *p2p.Config) {
	if ctx.IsSet(ListenPortFlag.Name) {
		cfg.ListenAddr = fmt.Sprintf(":%d", ctx.Int(ListenPortFlag.Name))
	}
}

// setNAT creates a port mapper from command line flags.
func setNAT(ctx *cli.Context, cfg *p2p.Config) {
	if ctx.IsSet(NATFlag.Name) {
		log.Info("NAT is setted", "value", ctx.String(NATFlag.Name))
		natif, err := nat.Parse(ctx.String(NATFlag.Name))
		if err != nil {
			Fatalf("Option %s: %v", NATFlag.Name, err)
		}
		cfg.NAT = natif
	}
}

// SplitAndTrim splits input separated by a comma
// and trims excessive white space from the substrings.
func SplitAndTrim(input string) (ret []string) {
	l := strings.Split(input, ",")
	for _, r := range l {
		if r = strings.TrimSpace(r); r != "" {
			ret = append(ret, r)
		}
	}
	return ret
}

// setHTTP creates the HTTP RPC listener interface string from the set
// command line flags, returning empty if the HTTP endpoint is disabled.
func setHTTP(ctx *cli.Context, cfg *node.Config) {
	if ctx.Bool(HTTPEnabledFlag.Name) {
		if cfg.HTTPHost == "" {
			cfg.HTTPHost = "127.0.0.1"
		}
		cfg.HTTPHost = ctx.String(HTTPListenAddrFlag.Name)
	}

	if ctx.IsSet(HTTPPortFlag.Name) {
		cfg.HTTPPort = ctx.Int(HTTPPortFlag.Name)
	}

	if ctx.IsSet(AuthListenFlag.Name) {
		cfg.AuthAddr = ctx.String(AuthListenFlag.Name)
	}
	if ctx.IsSet(AuthPortFlag.Name) {
		cfg.AuthPort = ctx.Int(AuthPortFlag.Name)
	}
	if ctx.IsSet(AuthVirtualHostsFlag.Name) {
		cfg.AuthVirtualHosts = SplitAndTrim(ctx.String(AuthVirtualHostsFlag.Name))
	}

	cfg.HTTPCors = SplitAndTrim(ctx.String(HTTPCORSDomainFlag.Name))
	cfg.HTTPModules = SplitAndTrim(ctx.String(HTTPApiFlag.Name))
	cfg.HTTPVirtualHosts = SplitAndTrim(ctx.String(HTTPVirtualHostsFlag.Name))

	if ctx.IsSet(HTTPPathPrefixFlag.Name) {
		cfg.HTTPPathPrefix = ctx.String(HTTPPathPrefixFlag.Name)
	}
	if ctx.IsSet(HTTPReadTimeoutFlag.Name) {
		cfg.HTTPTimeouts.ReadTimeout = ctx.Duration(HTTPReadTimeoutFlag.Name)
	}
	if ctx.IsSet(HTTPReadHeaderTimeoutFlag.Name) {
		cfg.HTTPTimeouts.ReadHeaderTimeout = ctx.Duration(HTTPReadHeaderTimeoutFlag.Name)
	}
	if ctx.IsSet(HTTPWriteTimeoutFlag.Name) {
		cfg.HTTPTimeouts.WriteTimeout = ctx.Duration(HTTPWriteTimeoutFlag.Name)
	}
	if ctx.IsSet(HTTPIdleTimeoutFlag.Name) {
		cfg.HTTPTimeouts.IdleTimeout = ctx.Duration(HTTPIdleTimeoutFlag.Name)
	}

	if ctx.IsSet(AllowUnprotectedTxsFlag.Name) {
		cfg.AllowUnprotectedTxs = ctx.Bool(AllowUnprotectedTxsFlag.Name)
	}

	if ctx.IsSet(BatchRequestLimitFlag.Name) {
		cfg.BatchRequestLimit = ctx.Int(BatchRequestLimitFlag.Name)
	}
	if ctx.IsSet(BatchResponseMaxSizeFlag.Name) {
		cfg.BatchResponseMaxSize = ctx.Int(BatchResponseMaxSizeFlag.Name)
	}
}

// setWS creates the WebSocket RPC listener interface string from the set
// command line flags, returning empty if the HTTP endpoint is disabled.
func setWS(ctx *cli.Context, cfg *node.Config) {
	if ctx.Bool(WSEnabledFlag.Name) {
		if cfg.WSHost == "" {
			cfg.WSHost = "127.0.0.1"
		}
		cfg.WSHost = ctx.String(WSListenAddrFlag.Name)
	}

	if ctx.IsSet(WSPortFlag.Name) {
		cfg.WSPort = ctx.Int(WSPortFlag.Name)
	}
	if ctx.IsSet(WSPathPrefixFlag.Name) {
		cfg.WSPathPrefix = ctx.String(WSPathPrefixFlag.Name)
	}
	cfg.WSOrigins = SplitAndTrim(ctx.String(WSAllowedOriginsFlag.Name))
	cfg.WSModules = SplitAndTrim(ctx.String(WSApiFlag.Name))
}

// setIPC creates an IPC path configuration from the set command line flags,
// returning an empty string if IPC was explicitly disabled, or the set path.
func setIPC(ctx *cli.Context, cfg *node.Config) {
	flags.CheckExclusive(ctx, IPCDisabledFlag, IPCPathFlag)
	switch {
	case ctx.Bool(IPCDisabledFlag.Name):
		cfg.IPCPath = ""
	case ctx.IsSet(IPCPathFlag.Name):
		cfg.IPCPath = ctx.String(IPCPathFlag.Name)
	}
}

// setLes shows the deprecation warnings for LES flags.
func setLes(ctx *cli.Context, cfg *ethconfig.Config) {
	if ctx.IsSet(LightServFlag.Name) {
		log.Warn("The light server has been deprecated, please remove this flag", "flag", LightServFlag.Name)
	}
	if ctx.IsSet(LightPeersFlag.Name) {
		log.Warn("The light server has been deprecated, please remove this flag", "flag", LightPeersFlag.Name)
	}
}

// MakeDatabaseHandles raises out the number of allowed file handles per process
// for XDC and returns half of the allowance to assign to the database.
func MakeDatabaseHandles(max int) int {
	limit, err := fdlimit.Maximum()
	if err != nil {
		Fatalf("Failed to retrieve file descriptor allowance: %v", err)
	}
	switch {
	case max == 0:
		// User didn't specify a meaningful value, use system limits
	case max < 128:
		// User specified something unhealthy, just use system defaults
		log.Error("File descriptor limit invalid (<128)", "had", max, "updated", limit)
	case max > limit:
		// User requested more than the OS allows, notify that we can't allocate it
		log.Warn("Requested file descriptors denied by OS", "req", max, "limit", limit)
	default:
		// User limit is meaningful and within allowed range, use that
		limit = max
	}
	raised, err := fdlimit.Raise(uint64(limit))
	if err != nil {
		Fatalf("Failed to raise file descriptor allowance: %v", err)
	}
	return int(raised / 2) // Leave half for networking and other stuff
}

// MakeAddress converts an account specified directly as a hex encoded string or
// a key index in the key store to an internal account representation.
func MakeAddress(ks *keystore.KeyStore, account string) (accounts.Account, error) {
	// If the specified account is a valid address, return it
	if common.IsHexAddress(account) {
		return accounts.Account{Address: common.HexToAddress(account)}, nil
	}
	// Otherwise try to interpret the account as a keystore index
	index, err := strconv.Atoi(account)
	if err != nil || index < 0 {
		return accounts.Account{}, fmt.Errorf("invalid account address or index %q", account)
	}
	log.Warn("-------------------------------------------------------------------")
	log.Warn("Referring to accounts by order in the keystore folder is dangerous!")
	log.Warn("This functionality is deprecated and will be removed in the future!")
	log.Warn("Please use explicit addresses! (can search via `XDC account list`)")
	log.Warn("-------------------------------------------------------------------")

	accs := ks.Accounts()
	if len(accs) <= index {
		return accounts.Account{}, fmt.Errorf("index %d higher than number of accounts %d", index, len(accs))
	}
	return accs[index], nil
}

// setEtherbase retrieves the etherbase either from the directly specified
// command line flags or from the keystore if CLI indexed.
func setEtherbase(ctx *cli.Context, ks *keystore.KeyStore, cfg *ethconfig.Config) {
	if ctx.IsSet(MinerEtherbaseFlag.Name) {
		account, err := MakeAddress(ks, ctx.String(MinerEtherbaseFlag.Name))
		if err != nil {
			Fatalf("Option %q: %v", MinerEtherbaseFlag.Name, err)
		}
		cfg.Miner.Etherbase = account.Address
	} else {
		if !ctx.IsSet(UnlockedAccountFlag.Name) {
			cfg.Miner.Etherbase = common.HexToAddress(ctx.String(MinerEtherbaseFlag.Name))
			log.Info("Set etherbase", "address", cfg.Miner.Etherbase.Hex())
		}
	}
}

// MakePasswordList reads password lines from the file specified by the global --password flag.
func MakePasswordList(ctx *cli.Context) []string {
	path := ctx.String(PasswordFileFlag.Name)
	if path == "" {
		return nil
	}
	text, err := os.ReadFile(path)
	if err != nil {
		Fatalf("Failed to read password file: %v", err)
	}
	lines := strings.Split(string(text), "\n")
	// Sanitise DOS line endings.
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
	}
	return lines
}

func SetP2PConfig(ctx *cli.Context, cfg *p2p.Config) {
	setNodeKey(ctx, cfg)
	setNAT(ctx, cfg)
	setListenAddress(ctx, cfg)
	setBootstrapNodes(ctx, cfg)
	setAllowlistAndDenylistForPeers(ctx, cfg)
	setBootstrapNodesV5(ctx, cfg)
	removeDenylistedPeers(cfg)

	if ctx.IsSet(MaxPeersFlag.Name) {
		cfg.MaxPeers = ctx.Int(MaxPeersFlag.Name)
	}
	ethPeers := cfg.MaxPeers
	log.Info("Maximum peer count", "ETH", ethPeers, "total", cfg.MaxPeers)

	if ctx.IsSet(MaxPendingPeersFlag.Name) {
		cfg.MaxPendingPeers = ctx.Int(MaxPendingPeersFlag.Name)
	}
	if ctx.IsSet(NoDiscoverFlag.Name) {
		cfg.NoDiscovery = ctx.Bool(NoDiscoverFlag.Name)
	}

	flags.CheckExclusive(ctx, DiscoveryV5Flag, NoDiscoverFlag)
	if ctx.IsSet(DiscoveryV5Flag.Name) {
		cfg.DiscoveryV5 = ctx.Bool(DiscoveryV5Flag.Name)
	}

	if netrestrict := ctx.String(NetrestrictFlag.Name); netrestrict != "" {
		list, err := netutil.ParseNetlist(netrestrict)
		if err != nil {
			Fatalf("Option %q: %v", NetrestrictFlag.Name, err)
		}
		cfg.NetRestrict = list
	}

	if ctx.Bool(DeveloperFlag.Name) {
		// --dev mode can't use p2p networking.
		cfg.MaxPeers = 0
		cfg.ListenAddr = ":0"
		cfg.NoDiscovery = true
		cfg.DiscoveryV5 = false
	}
}

// SetNodeConfig applies node-related command line flags to the config.
func SetNodeConfig(ctx *cli.Context, cfg *node.Config) {
	if ctx.IsSet(Enable0xPrefixFlag.Name) {
		log.Warn("The flag enable-0x-prefix is deprecated, please remove this flag")
		flags.CheckExclusive(ctx, Enable0xPrefixFlag, EnableXDCPrefixFlag)
	}
	SetP2PConfig(ctx, &cfg.P2P)
	setIPC(ctx, cfg)
	setHTTP(ctx, cfg)
	setWS(ctx, cfg)
	setNodeUserIdent(ctx, cfg)
	SetDataDir(ctx, cfg)
	setSmartCard(ctx, cfg)

	if ctx.IsSet(JWTSecretFlag.Name) {
		cfg.JWTSecret = ctx.String(JWTSecretFlag.Name)
	}

	if ctx.IsSet(EnablePersonal.Name) {
		log.Warn(fmt.Sprintf("Option --%s is deprecated. The 'personal' RPC namespace has been removed.", EnablePersonal.Name))
	}

	if ctx.IsSet(KeyStoreDirFlag.Name) {
		cfg.KeyStoreDir = ctx.String(KeyStoreDirFlag.Name)
	}
	if ctx.IsSet(LightKDFFlag.Name) {
		cfg.UseLightweightKDF = ctx.Bool(LightKDFFlag.Name)
	}
	if ctx.IsSet(NoUSBFlag.Name) || cfg.NoUSB {
		log.Warn("Option nousb is deprecated and USB is deactivated by default. Use --usb to enable")
	}
	if ctx.IsSet(USBFlag.Name) {
		cfg.USB = ctx.Bool(USBFlag.Name)
	}
	if ctx.IsSet(AnnounceTxsFlag.Name) {
		cfg.AnnounceTxs = ctx.Bool(AnnounceTxsFlag.Name)
	}

	// deprecation notice for log debug flags (TODO: find a more appropriate place to put these?)
	if ctx.IsSet(LogBacktraceAtFlag.Name) {
		log.Warn("log.backtrace flag is deprecated")
	}
	if ctx.IsSet(LogDebugFlag.Name) {
		log.Warn("log.debug flag is deprecated")
	}
}

func setSmartCard(ctx *cli.Context, cfg *node.Config) {
	// Skip enabling smartcards if no path is set
	path := ctx.String(SmartCardDaemonPathFlag.Name)
	if path == "" {
		return
	}
	// Sanity check that the smartcard path is valid
	fi, err := os.Stat(path)
	if err != nil {
		log.Info("Smartcard socket not found, disabling", "err", err)
		return
	}
	if fi.Mode()&os.ModeType != os.ModeSocket {
		log.Error("Invalid smartcard daemon path", "path", path, "type", fi.Mode())
		return
	}
	// Smartcard daemon path exists and is a socket, enable it
	cfg.SmartCardDaemonPath = path
}

func SetDataDir(ctx *cli.Context, cfg *node.Config) {
	switch {
	case ctx.IsSet(DataDirFlag.Name):
		cfg.DataDir = ctx.String(DataDirFlag.Name)
	case ctx.Bool(DeveloperFlag.Name):
		cfg.DataDir = "" // unless explicitly requested, use memory databases
	case ctx.Bool(TestnetFlag.Name) && cfg.DataDir == node.DefaultDataDir():
		cfg.DataDir = filepath.Join(node.DefaultDataDir(), "testnet")
	case ctx.Bool(DevnetFlag.Name) && cfg.DataDir == node.DefaultDataDir():
		cfg.DataDir = filepath.Join(node.DefaultDataDir(), "devnet")
	}
}

func setGPO(ctx *cli.Context, cfg *gasprice.Config) {
	if ctx.IsSet(GpoBlocksFlag.Name) {
		cfg.Blocks = ctx.Int(GpoBlocksFlag.Name)
	}
	if ctx.IsSet(GpoPercentileFlag.Name) {
		cfg.Percentile = ctx.Int(GpoPercentileFlag.Name)
	}
	if ctx.IsSet(GpoMaxGasPriceFlag.Name) {
		cfg.MaxPrice = big.NewInt(ctx.Int64(GpoMaxGasPriceFlag.Name))
	}
	if ctx.IsSet(GpoIgnoreGasPriceFlag.Name) {
		cfg.IgnorePrice = big.NewInt(ctx.Int64(GpoIgnoreGasPriceFlag.Name))
	}
}

func setTxPool(ctx *cli.Context, cfg *legacypool.Config) {
	if ctx.IsSet(TxPoolNoLocalsFlag.Name) {
		cfg.NoLocals = ctx.Bool(TxPoolNoLocalsFlag.Name)
	}
	if ctx.IsSet(TxPoolJournalFlag.Name) {
		cfg.Journal = ctx.String(TxPoolJournalFlag.Name)
	}
	if ctx.IsSet(TxPoolRejournalFlag.Name) {
		cfg.Rejournal = ctx.Duration(TxPoolRejournalFlag.Name)
	}
	if ctx.IsSet(TxPoolPriceLimitFlag.Name) {
		cfg.PriceLimit = ctx.Uint64(TxPoolPriceLimitFlag.Name)
	}
	if ctx.IsSet(TxPoolPriceBumpFlag.Name) {
		cfg.PriceBump = ctx.Uint64(TxPoolPriceBumpFlag.Name)
	}
	if ctx.IsSet(TxPoolAccountSlotsFlag.Name) {
		cfg.AccountSlots = ctx.Uint64(TxPoolAccountSlotsFlag.Name)
	}
	if ctx.IsSet(TxPoolGlobalSlotsFlag.Name) {
		cfg.GlobalSlots = ctx.Uint64(TxPoolGlobalSlotsFlag.Name)
	}
	if ctx.IsSet(TxPoolAccountQueueFlag.Name) {
		cfg.AccountQueue = ctx.Uint64(TxPoolAccountQueueFlag.Name)
	}
	if ctx.IsSet(TxPoolGlobalQueueFlag.Name) {
		cfg.GlobalQueue = ctx.Uint64(TxPoolGlobalQueueFlag.Name)
	}
	if ctx.IsSet(TxPoolLifetimeFlag.Name) {
		cfg.Lifetime = ctx.Duration(TxPoolLifetimeFlag.Name)
	}
}

func setMiner(ctx *cli.Context, cfg *miner.Config) {
	if ctx.IsSet(MinerExtraDataFlag.Name) {
		cfg.ExtraData = []byte(ctx.String(MinerExtraDataFlag.Name))
	}
	if ctx.IsSet(MinerGasLimitFlag.Name) {
		cfg.GasCeil = ctx.Uint64(MinerGasLimitFlag.Name)
	}
	if ctx.IsSet(MinerGasPriceFlag.Name) {
		cfg.GasPrice = flags.GlobalBig(ctx, MinerGasPriceFlag.Name)
	}
	if cfg.GasCeil == 0 {
		log.Warn("Sanitizing invalid miner gas limit", "provided", cfg.GasCeil, "updated", ethconfig.Defaults.Miner.GasCeil)
		cfg.GasCeil = ethconfig.Defaults.Miner.GasCeil
	}
}

func SetXDCXConfig(ctx *cli.Context, cfg *XDCx.Config, XDCDataDir string) {
	if ctx.IsSet(XDCXDataDirFlag.Name) {
		log.Warn("The flag XDCx-datadir or XDCx.datadir is deprecated, please remove this flag")
	}
	if ctx.IsSet(XDCXDBNameFlag.Name) {
		log.Warn("The flag XDCx-dbName or XDCx.dbName is deprecated, please remove this flag")
	}
	// XDCx datadir: XDCDataDir/XDCx
	cfg.DataDir = filepath.Join(XDCDataDir, "XDCx")
	cfg.DBName = "XDCdex"
	log.Info("Set XDCX config", "DataDir", cfg.DataDir, "DBName", cfg.DBName)
}

// parseSetHead parses the value of the --set-head flag. It accepts an absolute
// block number in decimal or 0x-prefixed hexadecimal, and a negative value
// stating how many blocks to roll back from the current head. Octal and binary
// literals, leading zeroes and a "+" sign are rejected on purpose: the flag is
// set by hand during rare recovery work, so the accepted input should have
// exactly one reading. A sign is only recognised as the very first character of
// the value; signs after the 0x prefix are rejected rather than handed to
// strconv.ParseInt, which accepts them and would give "0x-5" a second reading.
func parseSetHead(value string) (int64, error) {
	if value == "" {
		return 0, errors.New("empty value")
	}
	number, negative := value, false
	if number[0] == '-' {
		number, negative = number[1:], true
	} else if number[0] == '+' {
		return 0, errors.New(`unexpected "+" sign, use a negative value to roll back from the current head`)
	}
	if number == "" {
		return 0, errors.New("no digits after the sign")
	}
	// Only a single leading sign is allowed, otherwise "-5" would flip to "+5".
	if number[0] == '+' || number[0] == '-' {
		return 0, errors.New("unexpected second sign")
	}
	digits, base := number, 10
	switch {
	case len(number) >= 2 && number[0] == '0' && (number[1] == 'x' || number[1] == 'X'):
		digits, base = number[2:], 16
	case len(number) > 1 && number[0] == '0':
		return 0, errors.New("leading zeroes are not allowed")
	}
	if digits == "" {
		return 0, errors.New("no digits after the hex prefix")
	}
	// Validate the digits here instead of leaving it to strconv.ParseInt: it
	// accepts a leading sign whatever the base is, so "0x-5" would come back as
	// -5 and "-0x-5" would flip back to +5, giving the flag a second reading.
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if c >= '0' && c <= '9' {
			continue
		}
		if base == 16 && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			continue
		}
		return 0, errors.New("not a decimal or 0x-prefixed hexadecimal block number")
	}
	parsed, err := strconv.ParseInt(digits, base, 64)
	if err != nil {
		var numErr *strconv.NumError
		if errors.As(err, &numErr) && errors.Is(numErr.Err, strconv.ErrRange) {
			return 0, errors.New("block number out of range")
		}
		return 0, errors.New("not a decimal or 0x-prefixed hexadecimal block number")
	}
	if negative {
		parsed = -parsed
	}
	return parsed, nil
}

// SetEthConfig applies eth-related command line flags to the config.
func SetEthConfig(ctx *cli.Context, stack *node.Node, cfg *ethconfig.Config) {
	// Avoid conflicting network flags
	flags.CheckExclusive(ctx, MainnetFlag, TestnetFlag, DevnetFlag, DeveloperFlag)

	ks := stack.AccountManager().Backends(keystore.KeyStoreType)[0].(*keystore.KeyStore)
	setEtherbase(ctx, ks, cfg)
	setGPO(ctx, &cfg.GPO)
	setTxPool(ctx, &cfg.TxPool)
	setMiner(ctx, &cfg.Miner)
	setLes(ctx, cfg)
	cfg.AllowBuiltInCustomRecovery = ctx.Bool(AllowBuiltInConfigOverrideFlag.Name)
	cfg.ChainConfigMismatchPolicy = resolveChainConfigMismatchPolicyOrFatal(ctx, cfg.ChainConfigMismatchPolicy)

	// Cap the cache allowance and tune the garbage collector
	mem, err := gopsutil.VirtualMemory()
	if err == nil {
		if 32<<(^uintptr(0)>>63) == 32 && mem.Total > 2*1024*1024*1024 {
			log.Warn("Lowering memory allowance on 32bit arch", "available", mem.Total/1024/1024, "addressable", 2*1024)
			mem.Total = 2 * 1024 * 1024 * 1024
		}
		allowance := int(mem.Total / 1024 / 1024 / 3)
		if cache := ctx.Int(CacheFlag.Name); cache > allowance {
			log.Warn("Sanitizing cache to Go's GC limits", "provided", cache, "updated", allowance)
			ctx.Set(CacheFlag.Name, strconv.Itoa(allowance))
		}
	}
	// Ensure Go's GC ignores the database cache for trigger percentage
	cache := ctx.Int(CacheFlag.Name)
	gogc := max(20, min(100, 100/(float64(cache)/1024)))

	log.Debug("Sanitizing Go's GC trigger", "percent", int(gogc))
	godebug.SetGCPercent(int(gogc))

	if ctx.IsSet(SyncModeFlag.Name) {
		if err = cfg.SyncMode.UnmarshalText([]byte(ctx.String(SyncModeFlag.Name))); err != nil {
			Fatalf("invalid --syncmode flag: %v", err)
		}
	}
	pivotNumberSet := ctx.IsSet(FastSyncPivotNumberFlag.Name)
	pivotHashSet := ctx.IsSet(FastSyncPivotHashFlag.Name)
	pivotRootSet := ctx.IsSet(FastSyncPivotRootFlag.Name)
	pivotHash := ctx.String(FastSyncPivotHashFlag.Name)
	pivotRoot := ctx.String(FastSyncPivotRootFlag.Name)

	if pivotNumberSet {
		if !pivotHashSet || pivotHash == "" {
			Fatalf("--%s must be set if --%s is set", FastSyncPivotHashFlag.Name, FastSyncPivotNumberFlag.Name)
		}
		if !pivotRootSet || pivotRoot == "" {
			Fatalf("--%s must be set if --%s is set", FastSyncPivotRootFlag.Name, FastSyncPivotNumberFlag.Name)
		}
		cfg.FastSyncPivotNumber = ctx.Uint64(FastSyncPivotNumberFlag.Name)
		if cfg.FastSyncPivotNumber == 0 {
			Fatalf("--%s must be greater than 0 when explicitly set", FastSyncPivotNumberFlag.Name)
		}
		if err = cfg.FastSyncPivotHash.UnmarshalText([]byte(pivotHash)); err != nil {
			Fatalf("invalid --%s flag: %v", FastSyncPivotHashFlag.Name, err)
		}
		if err = cfg.FastSyncPivotRoot.UnmarshalText([]byte(pivotRoot)); err != nil {
			Fatalf("invalid --%s flag: %v", FastSyncPivotRootFlag.Name, err)
		}
	} else {
		if pivotHashSet {
			Fatalf("--%s must not be set without --%s", FastSyncPivotHashFlag.Name, FastSyncPivotNumberFlag.Name)
		}
		if pivotRootSet {
			Fatalf("--%s must not be set without --%s", FastSyncPivotRootFlag.Name, FastSyncPivotNumberFlag.Name)
		}
	}

	if ctx.IsSet(CacheFlag.Name) || ctx.IsSet(CacheDatabaseFlag.Name) {
		cfg.DatabaseCache = ctx.Int(CacheFlag.Name) * ctx.Int(CacheDatabaseFlag.Name) / 100
	}
	cfg.DatabaseHandles = MakeDatabaseHandles(ctx.Int(FDLimitFlag.Name))
	if ctx.IsSet(AncientFlag.Name) {
		cfg.DatabaseFreezer = ctx.String(AncientFlag.Name)
	}
	setImmutabilityThreshold(ctx)

	if gcmode := ctx.String(GCModeFlag.Name); gcmode != "full" && gcmode != "archive" {
		Fatalf("--%s must be either 'full' or 'archive'", GCModeFlag.Name)
	}
	cfg.NoPruning = ctx.String(GCModeFlag.Name) == "archive"
	if ctx.IsSet(HistoryModeFlag.Name) {
		if err := cfg.HistoryMode.UnmarshalText([]byte(ctx.String(HistoryModeFlag.Name))); err != nil {
			Fatalf("invalid --%s flag: %v", HistoryModeFlag.Name, err)
		}
	}
	if cfg.NoPruning && cfg.HistoryMode == rawdb.HistoryModeMinimal {
		Fatalf("--%s minimal cannot be combined with --%s archive", HistoryModeFlag.Name, GCModeFlag.Name)
	}
	cfg.Prefetch = ctx.Bool(CachePrefetchFlag.Name)
	if ctx.IsSet(CachePreimagesFlag.Name) {
		cfg.Preimages = ctx.Bool(CachePreimagesFlag.Name)
	}
	if cfg.NoPruning && !cfg.Preimages {
		cfg.Preimages = true
		log.Info("Enabling recording of key preimages since archive mode is used")
	}
	if ctx.IsSet(CacheFlag.Name) || ctx.IsSet(CacheTrieFlag.Name) {
		cfg.TrieCleanCache = ctx.Int(CacheFlag.Name) * ctx.Int(CacheTrieFlag.Name) / 100
	}
	if ctx.IsSet(CacheFlag.Name) || ctx.IsSet(CacheGCFlag.Name) {
		cfg.TrieDirtyCache = ctx.Int(CacheFlag.Name) * ctx.Int(CacheGCFlag.Name) / 100
	}
	if ctx.IsSet(RPCGlobalGasCapFlag.Name) {
		cfg.RPCGasCap = ctx.Uint64(RPCGlobalGasCapFlag.Name)
	}
	if ctx.IsSet(RPCGlobalTxFeeCapFlag.Name) {
		cfg.RPCTxFeeCap = ctx.Float64(RPCGlobalTxFeeCapFlag.Name)
	}
	if ctx.IsSet(RPCGlobalGasCapFlag.Name) {
		cfg.RPCGasCap = ctx.Uint64(RPCGlobalGasCapFlag.Name)
	}
	if ctx.IsSet(RPCGlobalRangeLimitFlag.Name) {
		cfg.RangeLimit = ctx.Uint64(RPCGlobalRangeLimitFlag.Name)
	}
	if ctx.IsSet(CacheLogSizeFlag.Name) {
		cfg.FilterLogCacheSize = ctx.Int(CacheLogSizeFlag.Name)
	}
	if ctx.IsSet(RPCGlobalLogQueryLimit.Name) {
		cfg.LogQueryLimit = ctx.Int(RPCGlobalLogQueryLimit.Name)
	}
	if ctx.IsSet(VMEnableDebugFlag.Name) {
		// TODO(fjl): force-enable this in --dev mode
		cfg.EnablePreimageRecording = ctx.Bool(VMEnableDebugFlag.Name)
	}
	if cfg.RPCGasCap != 0 {
		log.Info("Set global gas cap", "cap", cfg.RPCGasCap)
	} else {
		log.Info("Global gas cap disabled")
	}
	if ctx.IsSet(RPCGlobalEVMTimeoutFlag.Name) {
		cfg.RPCEVMTimeout = ctx.Duration(RPCGlobalEVMTimeoutFlag.Name)
	}
	if ctx.IsSet(StoreRewardFlag.Name) {
		common.StoreRewardFolder = filepath.Join(stack.DataDir(), "XDC", "rewards")
		if !common.FileExist(common.StoreRewardFolder) {
			os.Mkdir(common.StoreRewardFolder, os.ModePerm)
		}
	}
	if ctx.Bool(DeleteAllBadBlocksFlag.Name) {
		cfg.DeleteAllBadBlocks = true
	}
	if ctx.IsSet(SetHeadFlag.Name) {
		value := ctx.String(SetHeadFlag.Name)
		rollback, err := parseSetHead(value)
		if err != nil {
			Fatalf("invalid --%s value %q: %v", SetHeadFlag.Name, value, err)
		}
		if rollback == 0 {
			Fatalf("the flag --%s must not be 0 (pass a block number or a negative offset from the current head)", SetHeadFlag.Name)
		}
		common.RollbackNumber = rollback
	}

	// Override any default configs for hard coded networks.
	switch {
	case ctx.Bool(MainnetFlag.Name):
		if !ctx.IsSet(NetworkIdFlag.Name) {
			cfg.NetworkId = params.XDCMainnetChainConfig.ChainID.Uint64() // 50
		}
		cfg.Genesis = core.DefaultGenesisBlock()
	case ctx.Bool(TestnetFlag.Name):
		if !ctx.IsSet(NetworkIdFlag.Name) {
			cfg.NetworkId = params.TestnetChainConfig.ChainID.Uint64() // 51
		}
		cfg.Genesis = core.DefaultTestnetGenesisBlock()
	case ctx.Bool(DevnetFlag.Name):
		if !ctx.IsSet(NetworkIdFlag.Name) {
			cfg.NetworkId = params.DevnetChainConfig.ChainID.Uint64() // 551
		}
		cfg.Genesis = core.DefaultDevnetGenesisBlock()
	case ctx.Bool(DeveloperFlag.Name):
		// Create new developer account or reuse existing one
		var (
			developer accounts.Account
			err       error
		)
		if accs := ks.Accounts(); len(accs) > 0 {
			developer = ks.Accounts()[0]
		} else {
			developer, err = ks.NewAccount("")
			if err != nil {
				Fatalf("Failed to create developer account: %v", err)
			}
		}
		if err := ks.Unlock(developer, ""); err != nil {
			Fatalf("Failed to unlock developer account: %v", err)
		}
		log.Info("Using developer account", "address", developer.Address)

		cfg.Genesis = core.DeveloperGenesisBlock(uint64(ctx.Int(DeveloperPeriodFlag.Name)), developer.Address)
		if !ctx.IsSet(MinerGasPriceFlag.Name) {
			cfg.Miner.GasPrice = big.NewInt(1)
		}
	}

	// VM tracing config.
	if ctx.IsSet(VMTraceFlag.Name) {
		if name := ctx.String(VMTraceFlag.Name); name != "" {
			cfg.VMTrace = name
			cfg.VMTraceJsonConfig = ctx.String(VMTraceJsonConfigFlag.Name)
		}
	}
}

// RegisterEthService adds an Ethereum client to the stack.
func RegisterEthService(stack *node.Node, cfg *ethconfig.Config, XDCXServ *XDCx.XDCX, lendingServ *XDCxlending.Lending) (ethapi.Backend, *eth.Ethereum) {
	if cfg.SyncMode == downloader.LightSync {
		Fatalf("can't register eth service in light sync mode, light mode has been deprecated")
		return nil, nil
	}
	backend, err := eth.New(stack, cfg, XDCXServ, lendingServ)
	if err != nil {
		Fatalf("Failed to register the Ethereum service: %s", FormatChainConfigError(err))
	}
	stack.RegisterAPIs(tracers.APIs(backend.APIBackend))
	return backend.APIBackend, backend
}

// RegisterEthStatsService configures the Ethereum Stats daemon and adds it to the node.
func RegisterEthStatsService(stack *node.Node, backend ethapi.Backend, url string) {
	if err := ethstats.New(stack, backend, backend.Engine(), url); err != nil {
		Fatalf("Failed to register the Ethereum Stats service: %v", err)
	}
}

func RegisterXDCXService(stack *node.Node, cfg *XDCx.Config) (*XDCx.XDCX, *XDCxlending.Lending) {
	// register XDCx service
	XDCX, err := XDCx.New(stack, cfg)
	if err != nil {
		Fatalf("Failed to register the XDCx service: %v", err)
	}
	// register XDCxlending service
	lendingServ := XDCxlending.New(stack, XDCX)
	return XDCX, lendingServ
}

func SetNetworkFlagById(ctx *cli.Context, cfg *ethconfig.Config) {
	if ctx.IsSet(NetworkIdFlag.Name) {
		cfg.NetworkId = ctx.Uint64(NetworkIdFlag.Name)
		switch cfg.NetworkId {
		case params.XDCMainnetChainConfig.ChainID.Uint64(): // 50
			ctx.Set(MainnetFlag.Name, "true")
		case params.TestnetChainConfig.ChainID.Uint64(): // 51
			ctx.Set(TestnetFlag.Name, "true")
		case params.DevnetChainConfig.ChainID.Uint64(): // 551
			ctx.Set(DevnetFlag.Name, "true")
		}
	}
}

// SetupMetrics configures the metrics system.
func SetupMetrics(cfg *metrics.Config) {
	if !cfg.Enabled {
		return
	}
	log.Info("Enabling metrics collection")
	metrics.Enable()

	// InfluxDB exporter.
	var (
		enableExport   = cfg.EnableInfluxDB
		enableExportV2 = cfg.EnableInfluxDBV2
	)
	if cfg.EnableInfluxDB && cfg.EnableInfluxDBV2 {
		Fatalf("Flags %v can't be used at the same time", strings.Join([]string{MetricsEnableInfluxDBFlag.Name, MetricsEnableInfluxDBV2Flag.Name}, ", "))
	}
	var (
		endpoint = cfg.InfluxDBEndpoint
		database = cfg.InfluxDBDatabase
		username = cfg.InfluxDBUsername
		password = cfg.InfluxDBPassword

		token        = cfg.InfluxDBToken
		bucket       = cfg.InfluxDBBucket
		organization = cfg.InfluxDBOrganization
		tagsMap      = SplitTagsFlag(cfg.InfluxDBTags)
		interval     = cfg.InfluxDBInterval
	)
	if (enableExport || enableExportV2) && interval <= 0 {
		Fatalf("Invalid InfluxDB metrics interval %v, must be > 0", interval)
	}
	if enableExport {
		log.Info("Enabling metrics export to InfluxDB", "interval", interval)
		go influxdb.InfluxDBWithTags(metrics.DefaultRegistry, interval, endpoint, database, username, password, "geth.", tagsMap)
	} else if enableExportV2 {
		log.Info("Enabling metrics export to InfluxDB (v2)", "interval", interval)
		go influxdb.InfluxDBV2WithTags(metrics.DefaultRegistry, interval, endpoint, token, bucket, organization, "geth.", tagsMap)
	}

	// Expvar exporter.
	if cfg.HTTP != "" {
		address := net.JoinHostPort(cfg.HTTP, fmt.Sprintf("%d", cfg.Port))
		log.Info("Enabling stand-alone metrics HTTP endpoint", "address", address)
		exp.Setup(address)
	} else if cfg.HTTP == "" && cfg.Port != 0 {
		log.Warn(fmt.Sprintf("--%s specified without --%s, metrics server will not start.", MetricsPortFlag.Name, MetricsHTTPFlag.Name))
	}

	// Enable system metrics collection.
	go metrics.CollectProcessMetrics(3 * time.Second)
}

// SplitTagsFlag parses a comma-separated list of k=v metrics tags.
func SplitTagsFlag(tagsFlag string) map[string]string {
	tags := strings.Split(tagsFlag, ",")
	tagsMap := map[string]string{}

	for _, t := range tags {
		if t != "" {
			kv := strings.Split(t, "=")

			if len(kv) == 2 {
				tagsMap[kv[0]] = kv[1]
			}
		}
	}

	return tagsMap
}

// MakeChainDatabase open an LevelDB using the flags passed to the client and will hard crash if it fails.
func MakeChainDatabase(ctx *cli.Context, stack *node.Node, readonly bool) ethdb.Database {
	var (
		cache   = ctx.Int(CacheFlag.Name) * ctx.Int(CacheDatabaseFlag.Name) / 100
		handles = MakeDatabaseHandles(ctx.Int(FDLimitFlag.Name))
	)
	chainDb, err := stack.OpenDatabaseWithFreezer("chaindata", cache, handles, ctx.String(AncientFlag.Name), "", readonly)
	if err != nil {
		Fatalf("Could not open database: %v", err)
	}
	return chainDb
}

func MakeGenesis(ctx *cli.Context) *core.Genesis {
	var genesis *core.Genesis
	switch {
	case ctx.Bool(MainnetFlag.Name):
		genesis = core.DefaultGenesisBlock()
	case ctx.Bool(TestnetFlag.Name):
		genesis = core.DefaultTestnetGenesisBlock()
	case ctx.Bool(DevnetFlag.Name):
		genesis = core.DefaultDevnetGenesisBlock()
	case ctx.Bool(DeveloperFlag.Name):
		Fatalf("Developer chains are ephemeral")
	}
	return genesis
}

// formatBlockChainOpenError rewrites readonly startup failures into operator-
// facing remediation messages so config rewind and state-repair requirements
// remain actionable without exposing internal startup details.
func formatBlockChainOpenError(err error, readonly bool) string {
	if errors.Is(err, core.ErrGenesisAllocUnavailable) {
		return "Can't create BlockChain: " + core.GenesisAllocUnavailableRecoveryMessage
	}
	if !readonly {
		return fmt.Sprintf("Can't create BlockChain: %v", err)
	}
	switch {
	case errors.Is(err, core.ErrConfigMismatchPolicyExit):
		return "Can't open blockchain: " + FormatChainConfigError(err)
	case errors.Is(err, core.ErrReadOnlyGenesisStateRecovery):
		return "Can't open blockchain in readonly mode: genesis state is missing and requires recovery. Reopen the database in writable mode to recover the missing genesis state, then retry."
	case errors.Is(err, core.ErrReadOnlyHeadStateRepair):
		return "Can't open blockchain in readonly mode: the head state is missing or the head marker names no stored block, and the chain requires repair. Reopen the database in writable mode to repair it, then retry; a head marker that names no stored block resets the chain to genesis."
	case errors.Is(err, core.ErrReadOnlyBadHashRewind):
		return "Can't open blockchain in readonly mode: the local chain contains a denylisted hash and requires rewind. Reopen the database in writable mode so the chain can rewind past the denylisted hash, then retry."
	case errors.Is(err, core.ErrReadOnlyConfigRewind):
		return "Can't open blockchain in readonly mode: the selected chain-config mismatch policy requires rewind. Reopen in writable mode, or use --chain-config-mismatch-policy=ignore-mismatch to avoid rewind in readonly mode."
	case errors.Is(err, core.ErrReadOnlyConfigUpdate):
		return "Can't open blockchain in readonly mode: the selected chain-config mismatch policy requires writing chain config. Reopen in writable mode, or use --chain-config-mismatch-policy=ignore-mismatch in readonly mode."
	default:
		return fmt.Sprintf("Can't create BlockChain: %v", err)
	}
}

var makeChainFatalf = Fatalf

// makeCacheConfig assembles the trie cache configuration from the cache and GC
// mode flags. It mirrors the mapping SetEthConfig applies to the same flags:
// --cache is the whole allowance, --cache-trie sizes the clean trie cache and
// --cache-gc the dirty one. Archive mode disables the dirty cache and forces
// preimage recording.
func makeCacheConfig(ctx *cli.Context) *core.CacheConfig {
	if gcmode := ctx.String(GCModeFlag.Name); gcmode != "full" && gcmode != "archive" {
		makeChainFatalf("--%s must be either 'full' or 'archive'", GCModeFlag.Name)
	}
	cache := &core.CacheConfig{
		TrieCleanLimit:    ethconfig.Defaults.TrieCleanCache,
		TrieCleanPrefetch: ctx.Bool(CachePrefetchFlag.Name),
		TrieDirtyLimit:    ethconfig.Defaults.TrieDirtyCache,
		TrieDirtyDisabled: ctx.String(GCModeFlag.Name) == "archive",
		TrieTimeLimit:     ethconfig.Defaults.TrieTimeout,
		Preimages:         ctx.Bool(CachePreimagesFlag.Name),
	}
	if cache.TrieDirtyDisabled && !cache.Preimages {
		cache.Preimages = true
		log.Info("Enabling recording of key preimages since archive mode is used")
	}
	if ctx.IsSet(CacheFlag.Name) || ctx.IsSet(CacheTrieFlag.Name) {
		cache.TrieCleanLimit = ctx.Int(CacheFlag.Name) * ctx.Int(CacheTrieFlag.Name) / 100
	}
	if ctx.IsSet(CacheFlag.Name) || ctx.IsSet(CacheGCFlag.Name) {
		cache.TrieDirtyLimit = ctx.Int(CacheFlag.Name) * ctx.Int(CacheGCFlag.Name) / 100
	}
	return cache
}

// MakeChain creates a chain manager from set command line flags.
func MakeChain(ctx *cli.Context, stack *node.Node, readonly bool, configuredCompatPolicy string) (*core.BlockChain, ethdb.Database) {
	var (
		gspec        = MakeGenesis(ctx)
		chainDb      = MakeChainDatabase(ctx, stack, readonly)
		config       *params.ChainConfig
		ghash        common.Hash
		compatErr    *params.ConfigCompatError
		compatPolicy = core.ChainConfigMismatchPolicy(resolveChainConfigMismatchPolicyOrFatal(ctx, configuredCompatPolicy))
		err          error
	)
	// A minimal datadir has pruned history, which contradicts an archive node.
	if ctx.String(GCModeFlag.Name) == "archive" && rawdb.ReadHistoryMode(chainDb) == rawdb.HistoryModeMinimal {
		makeChainFatalf("--%s archive cannot be used on a datadir in minimal history mode", GCModeFlag.Name)
	}
	if readonly {
		// Readonly startup still needs compatibility metadata so chain open can
		// surface ErrReadOnlyConfigRewind instead of collapsing rewindable config
		// drift into a generic config conflict.
		config, ghash, compatErr, err = core.LoadChainConfigWithCompatWithPolicy(chainDb, gspec, ctx.Bool(AllowBuiltInConfigOverrideFlag.Name), compatPolicy)
		if err != nil {
			makeChainFatalf("%s", FormatChainConfigError(err))
		}
	} else {
		config, ghash, compatErr, err = core.SetupGenesisBlockWithPolicy(chainDb, gspec, ctx.Bool(AllowBuiltInConfigOverrideFlag.Name), compatPolicy)
		if err != nil {
			makeChainFatalf("%s", FormatChainConfigError(err))
		}
	}
	var engine consensus.Engine
	if config.XDPoS != nil {
		engine, err = XDPoS.New(config, chainDb)
		if err != nil {
			makeChainFatalf("%s", FormatChainConfigError(err))
		}
	} else {
		makeChainFatalf("Only support XDPoS consensus")
	}
	cache := makeCacheConfig(ctx)
	vmcfg := vm.Config{EnablePreimageRecording: ctx.Bool(VMEnableDebugFlag.Name)}
	if ctx.IsSet(VMTraceFlag.Name) {
		if name := ctx.String(VMTraceFlag.Name); name != "" {
			config := json.RawMessage(ctx.String(VMTraceJsonConfigFlag.Name))
			t, err := tracers.LiveDirectory.New(name, config)
			if err != nil {
				makeChainFatalf("Failed to create tracer %q: %v", name, err)
			}
			vmcfg.Tracer = t
		}
	}
	// Disable transaction indexing/unindexing by default.
	var chain *core.BlockChain
	if readonly {
		chain, err = core.NewBlockChainReadOnlyResolved(chainDb, cache, gspec, engine, vmcfg, config, ghash, compatErr, compatPolicy)
	} else {
		chain, err = core.NewBlockChainResolved(chainDb, cache, gspec, engine, vmcfg, config, ghash, compatErr, compatPolicy)
	}
	if err != nil {
		makeChainFatalf("%s", formatBlockChainOpenError(err, readonly))
	}

	return chain, chainDb
}

func resolveChainConfigMismatchPolicy(ctx *cli.Context, configured string) (string, error) {
	raw := configured
	errPrefix := "invalid ChainConfigMismatchPolicy in config"
	if ctx.IsSet(ChainConfigMismatchPolicyFlag.Name) {
		raw = ctx.String(ChainConfigMismatchPolicyFlag.Name)
		errPrefix = fmt.Sprintf("invalid --%s flag", ChainConfigMismatchPolicyFlag.Name)
	}
	policy, err := core.ParseChainConfigMismatchPolicy(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %w", errPrefix, err)
	}
	log.Info("Resolved chain config mismatch policy", "value", policy.String())
	return policy.String(), nil
}

func resolveChainConfigMismatchPolicyOrFatal(ctx *cli.Context, configured string) string {
	policy, err := resolveChainConfigMismatchPolicy(ctx, configured)
	if err != nil {
		makeChainFatalf("%v", err)
	}
	return policy
}

// ResolveChainConfigMismatchPolicyOrFatal exposes the validated startup policy
// to commands that resolve startup metadata outside MakeChain.
func ResolveChainConfigMismatchPolicyOrFatal(ctx *cli.Context, configured string) core.ChainConfigMismatchPolicy {
	return core.ChainConfigMismatchPolicy(resolveChainConfigMismatchPolicyOrFatal(ctx, configured))
}

// MakeConsolePreloads retrieves the absolute paths for the console JavaScript
// scripts to preload before starting.
func MakeConsolePreloads(ctx *cli.Context) []string {
	// Skip preloading if there's nothing to preload
	if ctx.String(PreloadJSFlag.Name) == "" {
		return nil
	}
	// Otherwise resolve absolute paths and return them
	preloads := []string{}

	assets := ctx.String(JSpathFlag.Name)
	for file := range strings.SplitSeq(ctx.String(PreloadJSFlag.Name), ",") {
		preloads = append(preloads, common.AbsolutePath(assets, strings.TrimSpace(file)))
	}
	return preloads
}

// find all filenames match the given pattern in the given root directory
func WalkMatch(root, pattern string) ([]string, error) {
	matches := []string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if matched, err := filepath.Match(pattern, filepath.Base(path)); err != nil {
			return err
		} else if matched {
			matches = append(matches, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return matches, nil
}

// RegisterFilterAPI adds the eth log filtering RPC API to the node.
func RegisterFilterAPI(stack *node.Node, backend ethapi.Backend, ethcfg *ethconfig.Config) *filters.FilterSystem {
	filterSystem := filters.NewFilterSystem(backend, filters.Config{
		LogCacheSize:  ethcfg.FilterLogCacheSize,
		LogQueryLimit: ethcfg.LogQueryLimit,
		RangeLimit:    ethcfg.RangeLimit,
	})
	stack.RegisterAPIs([]rpc.API{{
		Namespace: "eth",
		Service:   filters.NewFilterAPI(filterSystem, false),
	}})
	return filterSystem
}

// setImmutabilityThreshold applies the hidden --history.immutabilitythreshold
// override. It exists so tests and local devnets can make the chain freezer
// actually fire within minutes instead of days; production nodes must not use it.
func setImmutabilityThreshold(ctx *cli.Context) {
	if !ctx.IsSet(HistoryImmutabilityThresholdFlag.Name) {
		return
	}
	threshold := ctx.Uint64(HistoryImmutabilityThresholdFlag.Name)
	if threshold == params.DefaultFullImmutabilityThreshold {
		return
	}
	if threshold < params.MinFullImmutabilityThreshold {
		Fatalf("--%s must be at least %d: XDPoS reward and penalty hooks read block bodies and receipts at least 2*RewardCheckpoint (1800) blocks back, and the floor keeps a wide margin above that so freezing - and, under minimal history mode, pruning - stays clear of every consensus lookback",
			HistoryImmutabilityThresholdFlag.Name, params.MinFullImmutabilityThreshold)
	}
	params.FullImmutabilityThreshold = threshold
	log.Warn("Chain freezer immutability threshold overridden - DEVELOPMENT ONLY, not safe for a production node",
		"threshold", threshold, "default", params.DefaultFullImmutabilityThreshold)
}
