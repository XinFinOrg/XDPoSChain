// Copyright 2017 The go-ethereum Authors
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

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"github.com/XinFinOrg/XDPoSChain/XDCx"
	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/accounts/scwallet"
	"github.com/XinFinOrg/XDPoSChain/accounts/usbwallet"
	"github.com/XinFinOrg/XDPoSChain/cmd/utils"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi"
	"github.com/XinFinOrg/XDPoSChain/internal/flags"
	"github.com/XinFinOrg/XDPoSChain/internal/version"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/node"
	"github.com/naoina/toml"
	"github.com/urfave/cli/v2"
)

var (
	dumpConfigCommand = &cli.Command{
		Action:      dumpConfig,
		Name:        "dumpconfig",
		Usage:       "Show configuration values",
		ArgsUsage:   "",
		Flags:       slices.Concat(nodeFlags, rpcFlags),
		Description: `The dumpconfig command shows configuration values.`,
	}

	configFileFlag = &cli.StringFlag{
		Name:     "config",
		Usage:    "TOML configuration file",
		Category: flags.EthCategory,
	}
)

// These settings ensure that TOML keys use the same names as Go struct fields.
var tomlSettings = toml.Config{
	NormFieldName: func(rt reflect.Type, key string) string {
		return key
	},
	FieldToKey: func(rt reflect.Type, field string) string {
		return field
	},
	MissingField: func(rt reflect.Type, field string) error {
		link := ""
		if unicode.IsUpper(rune(rt.Name()[0])) && rt.PkgPath() != "main" {
			link = fmt.Sprintf(", see https://godoc.org/%s#%s for available fields", rt.PkgPath(), rt.Name())
		}
		return fmt.Errorf("field '%s' is not defined in %s%s", field, rt, link)
	},
}

type ethstatsConfig struct {
	URL string
}

type account struct {
	Unlocks   []string
	Passwords []string
}

type Bootnodes struct {
	Mainnet []string
	Testnet []string
}

type XDCConfig struct {
	Eth       ethconfig.Config
	Node      node.Config
	Ethstats  ethstatsConfig
	Metrics   metrics.Config
	XDCX      XDCx.Config
	Account   account
	Bootnodes Bootnodes
	Verbosity int
	NAT       string
}

func loadConfig(file string, cfg *XDCConfig) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	err = tomlSettings.NewDecoder(bufio.NewReader(f)).Decode(cfg)
	// Add file name to errors that have a line number.
	if _, ok := err.(*toml.LineError); ok {
		err = errors.New(file + ", " + err.Error())
	}
	return err
}

func defaultNodeConfig() node.Config {
	git, _ := version.VCS()
	cfg := node.DefaultConfig
	cfg.Name = clientIdentifier
	cfg.Version = version.WithCommit(git.Commit, git.Date)
	cfg.HTTPModules = []string{"eth", "net", "txpool", "web3", "XDPoS"}
	cfg.WSModules = []string{"eth", "net", "txpool", "web3", "XDPoS"}
	cfg.IPCPath = "XDC.ipc"
	return cfg
}

// pinnedLegacyRPCKeys returns the wide RPC settings that the config file
// overrides the safe defaults with and that still take effect because their
// flag is not set. The flag defaults themselves are safe, so a match can only
// come from the file. The cross-origin, module and virtual-host settings only
// matter once the corresponding server starts, which node.New decides on a
// non-empty host.
func pinnedLegacyRPCKeys(ctx *cli.Context, cfg *node.Config) []string {
	httpServing := cfg.HTTPHost != ""
	wsServing := cfg.WSHost != ""

	// setHTTP and setWS only apply the address flags when the corresponding
	// server is enabled. Without --http or --ws, an address flag is ignored and
	// the host from the config file still starts the wide listener, so it must
	// stay in the warning.
	httpAddrApplied := ctx.Bool(utils.HTTPEnabledFlag.Name) && ctx.IsSet(utils.HTTPListenAddrFlag.Name)
	wsAddrApplied := ctx.Bool(utils.WSEnabledFlag.Name) && ctx.IsSet(utils.WSListenAddrFlag.Name)

	var keys []string
	if !httpAddrApplied && cfg.HTTPHost != "" && !isLoopbackHost(cfg.HTTPHost) {
		keys = append(keys, "HTTPHost")
	}
	if httpServing && !ctx.IsSet(utils.HTTPCORSDomainFlag.Name) && slices.Contains(cfg.HTTPCors, "*") {
		keys = append(keys, "HTTPCors")
	}
	if httpServing && !ctx.IsSet(utils.HTTPApiFlag.Name) && hasModuleOutside(cfg.HTTPModules, utils.HTTPApiFlag.Value) {
		keys = append(keys, "HTTPModules")
	}
	if httpServing && !ctx.IsSet(utils.HTTPVirtualHostsFlag.Name) && slices.Contains(cfg.HTTPVirtualHosts, "*") {
		keys = append(keys, "HTTPVirtualHosts")
	}
	if !wsAddrApplied && cfg.WSHost != "" && !isLoopbackHost(cfg.WSHost) {
		keys = append(keys, "WSHost")
	}
	if wsServing && !ctx.IsSet(utils.WSAllowedOriginsFlag.Name) && slices.Contains(cfg.WSOrigins, "*") {
		keys = append(keys, "WSOrigins")
	}
	if wsServing && !ctx.IsSet(utils.WSApiFlag.Name) && hasModuleOutside(cfg.WSModules, utils.WSApiFlag.Value) {
		keys = append(keys, "WSModules")
	}
	return keys
}

// isLoopbackHost reports whether host binds the loopback interface. The safe
// defaults only listen on loopback, so any other pinned host widens the
// listener.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// hasModuleOutside reports whether modules enables a namespace that the safe
// flag default does not. An empty list enables every namespace.
func hasModuleOutside(modules []string, safe string) bool {
	if len(modules) == 0 {
		return true
	}
	allowed := utils.SplitAndTrim(safe)
	for _, module := range modules {
		if !slices.Contains(allowed, module) {
			return true
		}
	}
	return false
}

// loadBaseConfig loads the gethConfig based on the given command line
// parameters and config file.
func loadBaseConfig(ctx *cli.Context) XDCConfig {
	// Load defaults.
	cfg := XDCConfig{
		Eth:       ethconfig.Defaults,
		XDCX:      XDCx.DefaultConfig,
		Node:      defaultNodeConfig(),
		Metrics:   metrics.DefaultConfig,
		Verbosity: 3,
		NAT:       "",
	}
	// Load config file.
	if file := ctx.String(configFileFlag.Name); file != "" {
		if err := loadConfig(file, &cfg); err != nil {
			utils.Fatalf("%v", err)
		}
	}
	if ctx.IsSet(utils.MiningEnabledFlag.Name) {
		log.Warn("The flag --mine is deprecated and will be removed")
	}

	if !ctx.IsSet(utils.NATFlag.Name) && cfg.NAT != "" {
		ctx.Set(utils.NATFlag.Name, cfg.NAT)
	}

	if ctx.Bool(utils.EnableXDCPrefixFlag.Name) {
		common.Enable0xPrefix = false
	}

	utils.SetNetworkFlagById(ctx, &cfg.Eth)

	// Apply flags.
	utils.SetNodeConfig(ctx, &cfg.Node)

	if file := ctx.String(configFileFlag.Name); file != "" {
		if keys := pinnedLegacyRPCKeys(ctx, &cfg.Node); len(keys) > 0 {
			log.Warn("Config file sets RPC values that bypass the safe defaults",
				"file", file, "keys", keys, "docs", "docs/upgrade.md")
		}
	}
	return cfg
}

// resolvePasswordEnvs replaces each environment variable name in envs with the
// passwords it holds. Only the node startup path resolves them: dumpconfig
// keeps the names, so that it never prints the passwords.
func resolvePasswordEnvs(envs []string) []string {
	passwords := []string{}
	for _, env := range envs {
		if trimmed := strings.TrimSpace(env); trimmed != "" {
			value := os.Getenv(trimmed)
			for info := range strings.SplitSeq(value, ",") {
				if trimmed2 := strings.TrimSpace(info); trimmed2 != "" {
					passwords = append(passwords, trimmed2)
				}
			}
		}
	}
	return passwords
}

// makeConfigNode loads geth configuration and creates a blank node instance.
func makeConfigNode(ctx *cli.Context) (*node.Node, XDCConfig) {
	cfg := loadBaseConfig(ctx)
	stack, err := node.New(&cfg.Node)
	if err != nil {
		utils.Fatalf("Failed to create the protocol stack: %v", err)
	}
	// Node doesn't by default populate account manager backends
	if err := setAccountManagerBackends(stack.Config(), stack.AccountManager(), stack.KeyStoreDir()); err != nil {
		utils.Fatalf("Failed to set account manager backends: %v", err)
	}

	utils.SetEthConfig(ctx, stack, &cfg.Eth)
	if ctx.IsSet(utils.EthStatsURLFlag.Name) {
		cfg.Ethstats.URL = ctx.String(utils.EthStatsURLFlag.Name)
	}

	utils.SetXDCXConfig(ctx, &cfg.XDCX, cfg.Node.DataDir)

	applyMetricConfig(ctx, &cfg)

	return stack, cfg
}

// makeFullNode loads geth configuration and creates the Ethereum backend.
func makeFullNode(ctx *cli.Context) (*node.Node, ethapi.Backend, XDCConfig) {
	stack, cfg := makeConfigNode(ctx)
	cfg.Account.Passwords = resolvePasswordEnvs(cfg.Account.Passwords)

	// Start metrics export if enabled
	utils.SetupMetrics(&cfg.Metrics)

	// Register XDCX's OrderBook service if requested.
	// enable in default
	XDCXServ, lendingServ := utils.RegisterXDCXService(stack, &cfg.XDCX)
	backend, eth := utils.RegisterEthService(stack, &cfg.Eth, XDCXServ, lendingServ)

	// Create gauge with geth system and build information
	if eth != nil { // The 'eth' backend may be nil in light mode
		protos := make([]string, 0, len(eth.Protocols()))
		for _, p := range eth.Protocols() {
			protos = append(protos, fmt.Sprintf("%v/%d", p.Name, p.Version))
		}
		metrics.NewRegisteredGaugeInfo("xdc/info", nil).Update(metrics.GaugeInfoValue{
			"arch":          runtime.GOARCH,
			"os":            runtime.GOOS,
			"version":       cfg.Node.Version,
			"eth_protocols": strings.Join(protos, ","),
		})
	}

	// Add the Ethereum Stats daemon if requested.
	if cfg.Ethstats.URL != "" {
		utils.RegisterEthStatsService(stack, backend, cfg.Ethstats.URL)
	}

	return stack, backend, cfg
}

// dumpConfig is the dumpconfig command.
func dumpConfig(ctx *cli.Context) error {
	_, cfg := makeConfigNode(ctx)
	comment := ""

	if cfg.Eth.Genesis != nil {
		cfg.Eth.Genesis = nil
		comment += "# Note: this config doesn't contain the genesis block.\n\n"
	}
	// The default credentials are public, so only non-default values are worth
	// a note; the fields are cleared either way so the dump carries none.
	if hasNonDefaultInfluxDBCredentials(cfg.Metrics) {
		comment += "# Note: this config doesn't contain the metrics InfluxDB credentials.\n\n"
	}
	cfg.Metrics.InfluxDBUsername = ""
	cfg.Metrics.InfluxDBPassword = ""
	cfg.Metrics.InfluxDBToken = ""
	if stripped := stripEndpointCredentials(cfg.Metrics.InfluxDBEndpoint); stripped != cfg.Metrics.InfluxDBEndpoint {
		cfg.Metrics.InfluxDBEndpoint = stripped
		comment += "# Note: this config doesn't contain the credentials embedded in the metrics InfluxDB endpoint.\n\n"
	}
	if stripped := stripEthstatsSecret(cfg.Ethstats.URL); stripped != cfg.Ethstats.URL {
		cfg.Ethstats.URL = stripped
		comment += "# Note: this config doesn't contain the ethstats secret.\n\n"
	}

	out, err := tomlSettings.Marshal(&cfg)
	if err != nil {
		return err
	}
	io.WriteString(os.Stdout, comment)
	os.Stdout.Write(out)
	return nil
}

// hasNonDefaultInfluxDBCredentials reports whether cfg carries InfluxDB
// credentials other than the public defaults, which are not secrets and would
// otherwise make every dump print the omission note.
func hasNonDefaultInfluxDBCredentials(cfg metrics.Config) bool {
	return (cfg.InfluxDBUsername != "" && cfg.InfluxDBUsername != metrics.DefaultConfig.InfluxDBUsername) ||
		(cfg.InfluxDBPassword != "" && cfg.InfluxDBPassword != metrics.DefaultConfig.InfluxDBPassword) ||
		(cfg.InfluxDBToken != "" && cfg.InfluxDBToken != metrics.DefaultConfig.InfluxDBToken)
}

// stripEndpointCredentials removes the userinfo from an InfluxDB endpoint of
// the form <scheme>://user:pass@host:port, keeping the scheme, host and port.
// Scheme-less endpoints are parsed as an authority too, so user:pass@host:port
// becomes host:port, which url.Parse alone would read as the scheme "user".
func stripEndpointCredentials(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return stripEndpointUserinfo(endpoint)
	}
	if u.User == nil {
		// url.Parse reads a scheme-less endpoint as an opaque URL, so only a
		// "://" before the authority marks a scheme; one in the path or query
		// does not, and the endpoint still needs its userinfo stripped.
		if i := strings.Index(endpoint, "://"); i != -1 && !strings.ContainsAny(endpoint[:i], "/?#@") {
			return endpoint
		}
		if u, err = url.Parse("//" + endpoint); err != nil {
			return stripEndpointUserinfo(endpoint)
		}
		if u.User == nil {
			return endpoint
		}
		u.User = nil
		return strings.TrimPrefix(u.String(), "//")
	}
	u.User = nil
	return u.String()
}

// stripEndpointUserinfo removes the userinfo from an endpoint that url.Parse
// rejected, so a malformed endpoint cannot carry credentials into the dump.
// The prefix is an optional scheme and a protocol-relative "//"; the authority
// ends at the first '/', '?' or '#' after it, and the last '@' in it separates
// the userinfo from the host, as in url.Parse.
func stripEndpointUserinfo(endpoint string) string {
	rest := endpoint
	prefix := ""
	if i := strings.Index(endpoint, "://"); i != -1 && !strings.ContainsAny(endpoint[:i], "/?#@") {
		prefix, rest = endpoint[:i+3], endpoint[i+3:]
	}
	if strings.HasPrefix(rest, "//") {
		prefix += "//"
		rest = rest[2:]
	}
	authority, suffix := rest, ""
	if i := strings.IndexAny(authority, "/?#"); i != -1 {
		authority, suffix = authority[:i], authority[i:]
	}
	if at := strings.LastIndex(authority, "@"); at != -1 {
		authority = authority[at+1:]
	}
	return prefix + authority + suffix
}

// stripEthstatsSecret removes the secret from an ethstats URL of the form
// <nodename:secret@host:port>, keeping the node name and the host address.
// It splits the URL the same way as ethstats.parseEthstatsURL, so the removed
// part is exactly the password that client would have used.
func stripEthstatsSecret(url string) string {
	hostIndex := strings.LastIndex(url, "@")
	if hostIndex == -1 {
		return url
	}
	nodename := url[:hostIndex]
	if passIndex := strings.LastIndex(nodename, ":"); passIndex != -1 {
		nodename = nodename[:passIndex]
		// parseEthstatsURL reads everything before the last colon as the
		// node name, so a node name that still contains one needs an empty
		// secret delimiter to survive a dump and reload.
		if strings.Contains(nodename, ":") {
			nodename += ":"
		}
	}
	return nodename + url[hostIndex:]
}

func applyMetricConfig(ctx *cli.Context, cfg *XDCConfig) {
	if ctx.IsSet(utils.MetricsEnabledFlag.Name) {
		cfg.Metrics.Enabled = ctx.Bool(utils.MetricsEnabledFlag.Name)
	}
	if ctx.IsSet(utils.MetricsEnabledExpensiveFlag.Name) {
		log.Warn("Expensive metrics are collected by default, please remove this flag", "flag", utils.MetricsEnabledExpensiveFlag.Name)
	}
	if ctx.IsSet(utils.MetricsHTTPFlag.Name) {
		cfg.Metrics.HTTP = ctx.String(utils.MetricsHTTPFlag.Name)
	}
	if ctx.IsSet(utils.MetricsPortFlag.Name) {
		cfg.Metrics.Port = ctx.Int(utils.MetricsPortFlag.Name)
	}
	if ctx.IsSet(utils.MetricsEnableInfluxDBFlag.Name) {
		cfg.Metrics.EnableInfluxDB = ctx.Bool(utils.MetricsEnableInfluxDBFlag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBEndpointFlag.Name) {
		cfg.Metrics.InfluxDBEndpoint = ctx.String(utils.MetricsInfluxDBEndpointFlag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBDatabaseFlag.Name) {
		cfg.Metrics.InfluxDBDatabase = ctx.String(utils.MetricsInfluxDBDatabaseFlag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBUsernameFlag.Name) {
		cfg.Metrics.InfluxDBUsername = ctx.String(utils.MetricsInfluxDBUsernameFlag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBPasswordFlag.Name) {
		cfg.Metrics.InfluxDBPassword = ctx.String(utils.MetricsInfluxDBPasswordFlag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBTagsFlag.Name) {
		cfg.Metrics.InfluxDBTags = ctx.String(utils.MetricsInfluxDBTagsFlag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBIntervalFlag.Name) {
		cfg.Metrics.InfluxDBInterval = ctx.Duration(utils.MetricsInfluxDBIntervalFlag.Name)
		if cfg.Metrics.InfluxDBInterval <= 0 {
			utils.Fatalf("invalid metrics InfluxDB interval %v: must be greater than 0", cfg.Metrics.InfluxDBInterval)
		}
	}
	if ctx.IsSet(utils.MetricsEnableInfluxDBV2Flag.Name) {
		cfg.Metrics.EnableInfluxDBV2 = ctx.Bool(utils.MetricsEnableInfluxDBV2Flag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBTokenFlag.Name) {
		cfg.Metrics.InfluxDBToken = ctx.String(utils.MetricsInfluxDBTokenFlag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBBucketFlag.Name) {
		cfg.Metrics.InfluxDBBucket = ctx.String(utils.MetricsInfluxDBBucketFlag.Name)
	}
	if ctx.IsSet(utils.MetricsInfluxDBOrganizationFlag.Name) {
		cfg.Metrics.InfluxDBOrganization = ctx.String(utils.MetricsInfluxDBOrganizationFlag.Name)
	}
	// Sanity-check the commandline flags. It is fine if some unused fields is part
	// of the toml-config, but we expect the commandline to only contain relevant
	// arguments, otherwise it indicates an error.
	var (
		enableExport   = ctx.Bool(utils.MetricsEnableInfluxDBFlag.Name)
		enableExportV2 = ctx.Bool(utils.MetricsEnableInfluxDBV2Flag.Name)
	)
	if enableExport || enableExportV2 {
		v1FlagIsSet := ctx.IsSet(utils.MetricsInfluxDBUsernameFlag.Name) ||
			ctx.IsSet(utils.MetricsInfluxDBPasswordFlag.Name)

		v2FlagIsSet := ctx.IsSet(utils.MetricsInfluxDBTokenFlag.Name) ||
			ctx.IsSet(utils.MetricsInfluxDBOrganizationFlag.Name) ||
			ctx.IsSet(utils.MetricsInfluxDBBucketFlag.Name)

		if enableExport && v2FlagIsSet {
			utils.Fatalf("Flags --%s, --%s, --%s are only available for influxdb-v2", utils.MetricsInfluxDBOrganizationFlag.Name, utils.MetricsInfluxDBTokenFlag.Name, utils.MetricsInfluxDBBucketFlag.Name)
		} else if enableExportV2 && v1FlagIsSet {
			utils.Fatalf("Flags --%s, --%s are only available for influxdb-v1", utils.MetricsInfluxDBUsernameFlag.Name, utils.MetricsInfluxDBPasswordFlag.Name)
		}
	}
}

func setAccountManagerBackends(conf *node.Config, am *accounts.Manager, keydir string) error {
	scryptN := keystore.StandardScryptN
	scryptP := keystore.StandardScryptP
	if conf.UseLightweightKDF {
		scryptN = keystore.LightScryptN
		scryptP = keystore.LightScryptP
	}

	// For now, we're using EITHER external signer OR local signers.
	// If/when we implement some form of lockfile for USB and keystore wallets,
	// we can have both, but it's very confusing for the user to see the same
	// accounts in both externally and locally, plus very racey.
	am.AddBackend(keystore.NewKeyStore(keydir, scryptN, scryptP))
	if conf.USB {
		// Start a USB hub for Ledger hardware wallets
		if ledgerhub, err := usbwallet.NewLedgerHub(); err != nil {
			log.Warn(fmt.Sprintf("Failed to start Ledger hub, disabling: %v", err))
		} else {
			am.AddBackend(ledgerhub)
		}
		// Start a USB hub for Trezor hardware wallets (HID version)
		if trezorhub, err := usbwallet.NewTrezorHubWithHID(); err != nil {
			log.Warn(fmt.Sprintf("Failed to start HID Trezor hub, disabling: %v", err))
		} else {
			am.AddBackend(trezorhub)
		}
		// Start a USB hub for Trezor hardware wallets (WebUSB version)
		if trezorhub, err := usbwallet.NewTrezorHubWithWebUSB(); err != nil {
			log.Warn(fmt.Sprintf("Failed to start WebUSB Trezor hub, disabling: %v", err))
		} else {
			am.AddBackend(trezorhub)
		}
	}
	if len(conf.SmartCardDaemonPath) > 0 {
		// Start a smart card hub
		if schub, err := scwallet.NewHub(conf.SmartCardDaemonPath, scwallet.Scheme, keydir); err != nil {
			log.Warn(fmt.Sprintf("Failed to start smart card hub, disabling: %v", err))
		} else {
			am.AddBackend(schub)
		}
	}

	return nil
}
