// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/cmd/utils"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/node"
	"github.com/urfave/cli/v2"
)

// TestDefaultModulesMatchFlagDefaults keeps --help honest: defaultNodeConfig is
// what actually applies, the flag Value only feeds the help text.
func TestDefaultModulesMatchFlagDefaults(t *testing.T) {
	cfg := defaultNodeConfig()
	if got, want := strings.Join(cfg.HTTPModules, ","), utils.HTTPApiFlag.Value; got != want {
		t.Errorf("HTTPModules = %q, want flag default %q", got, want)
	}
	if got, want := strings.Join(cfg.WSModules, ","), utils.WSApiFlag.Value; got != want {
		t.Errorf("WSModules = %q, want flag default %q", got, want)
	}
}

func legacyKeysContext(t *testing.T, set map[string]string) *cli.Context {
	t.Helper()

	flagSet := flag.NewFlagSet("legacy-rpc-keys", flag.ContinueOnError)
	for _, name := range []string{
		utils.HTTPListenAddrFlag.Name, utils.HTTPCORSDomainFlag.Name,
		utils.HTTPVirtualHostsFlag.Name, utils.HTTPApiFlag.Name,
		utils.WSListenAddrFlag.Name, utils.WSAllowedOriginsFlag.Name,
		utils.WSApiFlag.Name,
	} {
		flagSet.String(name, "", "")
	}
	flagSet.Bool(utils.HTTPEnabledFlag.Name, false, "")
	flagSet.Bool(utils.WSEnabledFlag.Name, false, "")
	for name, value := range set {
		if err := flagSet.Set(name, value); err != nil {
			t.Fatalf("setting %s: %v", name, err)
		}
	}
	return cli.NewContext(cli.NewApp(), flagSet, nil)
}

func TestPinnedLegacyRPCKeys(t *testing.T) {
	modules := defaultNodeConfig().HTTPModules
	pinned := node.Config{
		HTTPHost:         "0.0.0.0",
		HTTPCors:         []string{"*"},
		HTTPVirtualHosts: []string{"*"},
		HTTPModules:      modules,
		WSHost:           "0.0.0.0",
		WSOrigins:        []string{"*"},
		WSModules:        modules,
	}
	tests := []struct {
		name string
		cfg  node.Config
		set  map[string]string
		want []string
	}{
		{"all pinned", pinned, nil, []string{"HTTPHost", "HTTPCors", "HTTPVirtualHosts", "WSHost", "WSOrigins"}},
		{"flags override two", pinned, map[string]string{"http": "true", "http-addr": "1.2.3.4", "http-corsdomain": "a.example"}, []string{"HTTPVirtualHosts", "WSHost", "WSOrigins"}},
		{"address flags without the servers", pinned, map[string]string{"http-addr": "1.2.3.4", "ws-addr": "1.2.3.4"}, []string{"HTTPHost", "HTTPCors", "HTTPVirtualHosts", "WSHost", "WSOrigins"}},
		{"enabled servers apply the address flags", pinned, map[string]string{"http": "true", "http-addr": "1.2.3.4", "ws": "true", "ws-addr": "1.2.3.4"}, []string{"HTTPCors", "HTTPVirtualHosts", "WSOrigins"}},
		{"safe config", node.Config{HTTPHost: "127.0.0.1", HTTPVirtualHosts: []string{"localhost"}, HTTPModules: modules, WSModules: modules}, nil, nil},
		{"http server off hides cors and vhosts", node.Config{HTTPCors: []string{"*"}, HTTPVirtualHosts: []string{"*"}}, nil, nil},
		{"ws server off hides origins", node.Config{WSOrigins: []string{"*"}}, nil, nil},
		{"non-loopback ipv4 host", node.Config{HTTPHost: "10.0.0.2", HTTPModules: modules}, nil, []string{"HTTPHost"}},
		{"ipv6 unspecified host", node.Config{WSHost: "::", WSModules: modules}, nil, []string{"WSHost"}},
		{"loopback ipv6 host", node.Config{HTTPHost: "::1", HTTPModules: modules}, nil, nil},
		{"localhost name", node.Config{WSHost: "localhost", WSModules: modules}, nil, nil},
		{"extra http module", node.Config{HTTPHost: "127.0.0.1", HTTPModules: []string{"eth", "admin"}}, nil, []string{"HTTPModules"}},
		{"extra ws module", node.Config{WSHost: "127.0.0.1", WSModules: []string{"personal"}}, nil, []string{"WSModules"}},
		{"default modules", node.Config{HTTPHost: "127.0.0.1", HTTPModules: modules}, nil, nil},
		{"nil http modules", node.Config{HTTPHost: "127.0.0.1"}, nil, []string{"HTTPModules"}},
		{"empty ws modules", node.Config{WSHost: "127.0.0.1", WSModules: []string{}}, nil, []string{"WSModules"}},
		{"explicit module flag", node.Config{HTTPHost: "127.0.0.1", HTTPModules: []string{"admin"}}, map[string]string{"http-api": "admin"}, nil},
		{"modules with server off", node.Config{HTTPModules: []string{"admin"}}, nil, nil},
	}
	for _, tt := range tests {
		cfg := tt.cfg
		got := pinnedLegacyRPCKeys(legacyKeysContext(t, tt.set), &cfg)
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: keys = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// warningHandler records log records so the startup warning can be inspected
// without parsing formatted lines.
type warningHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *warningHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *warningHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}

func (h *warningHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *warningHandler) WithGroup(string) slog.Handler      { return h }

func (h *warningHandler) warnings() []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []slog.Record
	for _, r := range h.records {
		if r.Level >= slog.LevelWarn {
			out = append(out, r)
		}
	}
	return out
}

func captureWarnings(t *testing.T) *warningHandler {
	t.Helper()

	h := &warningHandler{}
	previous := log.Root()
	log.SetDefault(log.NewLogger(h))
	t.Cleanup(func() { log.SetDefault(previous) })
	return h
}

// loadBaseConfigWithFile runs loadBaseConfig through the real flag set, the way
// the XDC command and its dumpconfig subcommand do.
func loadBaseConfigWithFile(t *testing.T, file string, args ...string) XDCConfig {
	t.Helper()

	var cfg XDCConfig
	app := &cli.App{
		Name:  "config-test",
		Flags: slices.Concat(nodeFlags, rpcFlags),
		Action: func(ctx *cli.Context) error {
			cfg = loadBaseConfig(ctx)
			return nil
		},
	}
	argv := append([]string{"config-test", "--config", file}, args...)
	if err := app.Run(argv); err != nil {
		t.Fatalf("running %v: %v", argv, err)
	}
	return cfg
}

// TestLoadBaseConfigWarnsOnPinnedLegacyRPC drives the warn call itself: the
// helper test above stays green even if loadBaseConfig stops warning.
func TestLoadBaseConfigWarnsOnPinnedLegacyRPC(t *testing.T) {
	const legacy = `
[Node]
HTTPHost = "0.0.0.0"
HTTPCors = ["*"]
HTTPVirtualHosts = ["*"]
WSHost = "0.0.0.0"
WSOrigins = ["*"]
`
	const crossOriginOnly = `
[Node]
HTTPCors = ["*"]
HTTPVirtualHosts = ["*"]
WSOrigins = ["*"]
`
	const safe = `
[Node]
HTTPHost = "127.0.0.1"
HTTPVirtualHosts = ["localhost"]
WSHost = "127.0.0.1"
`
	const emptyHTTPModules = `
[Node]
HTTPHost = "127.0.0.1"
HTTPModules = []
`
	const emptyWSModules = `
[Node]
WSHost = "127.0.0.1"
WSModules = []
`
	tests := []struct {
		name         string
		toml         string
		args         []string
		want         []string // nil means no warning expected
		wantHTTPHost string
	}{
		{"legacy dump pins every key", legacy, nil, []string{"HTTPHost", "HTTPCors", "HTTPVirtualHosts", "WSHost", "WSOrigins"}, "0.0.0.0"},
		{"cross-origin keys without a running server", crossOriginOnly, nil, nil, ""},
		{"flag overrides one key", legacy, []string{"--http-corsdomain="}, []string{"HTTPHost", "HTTPVirtualHosts", "WSHost", "WSOrigins"}, "0.0.0.0"},
		{"address flag without the server", legacy, []string{"--http-addr=127.0.0.1"}, []string{"HTTPHost", "HTTPCors", "HTTPVirtualHosts", "WSHost", "WSOrigins"}, "0.0.0.0"},
		{"enabled server applies the address", legacy, []string{"--http", "--http-addr=127.0.0.1", "--ws", "--ws-addr=127.0.0.1"}, []string{"HTTPCors", "HTTPVirtualHosts", "WSOrigins"}, "127.0.0.1"},
		{"safe config", safe, nil, nil, "127.0.0.1"},
		{"empty http modules", emptyHTTPModules, nil, []string{"HTTPModules"}, "127.0.0.1"},
		{"empty ws modules", emptyWSModules, nil, []string{"WSModules"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(file, []byte(tt.toml), 0o600); err != nil {
				t.Fatalf("writing config file: %v", err)
			}
			h := captureWarnings(t)
			cfg := loadBaseConfigWithFile(t, file, tt.args...)

			var got []string
			for _, r := range h.warnings() {
				if r.Message != "Config file sets RPC values that bypass the safe defaults" {
					t.Fatalf("unexpected warning %q", r.Message)
				}
				r.Attrs(func(attr slog.Attr) bool {
					if attr.Key == "keys" {
						got = attr.Value.Any().([]string)
					}
					return true
				})
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("keys = %v, want %v", got, tt.want)
			}
			if tt.wantHTTPHost != "" && cfg.Node.HTTPHost != tt.wantHTTPHost {
				t.Errorf("HTTPHost = %q, want %q", cfg.Node.HTTPHost, tt.wantHTTPHost)
			}
		})
	}
}
