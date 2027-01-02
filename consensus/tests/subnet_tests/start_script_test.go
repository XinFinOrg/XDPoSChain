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

package subnet_tests

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func subnetStartScriptPath(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "..", "cicd", "subnet", "start.sh"))
	if err != nil {
		t.Fatalf("resolve start.sh path: %v", err)
	}
	return path
}

func writeFakeXDC(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "fake-xdc.sh")
	script := `#!/bin/bash
set -euo pipefail
case "${1:-}" in
  account)
    sub="${2:-}"
    if [ "$sub" = "import" ]; then
      keyfile="${@: -1}"
      key=$(cat "$keyfile")
      if [ "${FAKE_IMPORT_FAIL:-0}" = "1" ] || [ "$key" = "invalidkey" ]; then
        echo "Fatal: Failed to load the private key" >&2
        exit 1
      fi
      # Simulate "account already exists" only when targeting FAKE_DATA_DIR.
      datadir=""
      prev=""
      for arg in "$@"; do
        if [ "$prev" = "--datadir" ]; then datadir="$arg"; fi
        prev="$arg"
      done
      if [ "${FAKE_ALREADY_EXISTS:-0}" = "1" ] && [ "$datadir" = "${FAKE_DATA_DIR:-}" ]; then
        echo "Fatal: Could not create the account: account already exists" >&2
        exit 1
      fi
      addr="${FAKE_IMPORT_ADDR:-xdcbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}"
      echo "Address: {$addr}"
      exit 0
    elif [ "$sub" = "list" ]; then
      printf '%s\n' "${FAKE_ACCOUNT_LIST:-Account #0: {bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}}"
      seq 1 "${FAKE_EXTRA_ACCOUNTS:-0}" | awk '{printf "Account #%d: {%040d}\n", $1, $1}'
      exit 0
    fi
    ;;
esac

# Check for init subcommand: XDC --datadir <dir> init <genesis>
for arg in "$@"; do
  if [ "$arg" = "init" ]; then
    mkdir -p "$FAKE_DATA_DIR/XDC/chaindata"
    if [ "${FAKE_INIT_FAIL:-0}" = "1" ]; then
      echo "Fatal: invalid genesis" >&2
      exit 1
    fi
    echo "Successfully wrote genesis state"
    exit 0
  fi
done

# Runtime launch: record every argument one per line.
printf '%s\n' "$@" > "$FAKE_ARGS_FILE"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake xdc: %v", err)
	}
	return bin
}

func runStartScript(t *testing.T, env map[string]string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", subnetStartScriptPath(t))
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestSubnetStartScriptFailureModesAndCleanup(t *testing.T) {
	scriptDir := t.TempDir()
	fakeXDC := writeFakeXDC(t, scriptDir)
	tmpDir := t.TempDir()
	dataDir := filepath.Join(t.TempDir(), "xdcchain")
	genesis := filepath.Join(scriptDir, "genesis.json")
	pwd := filepath.Join(scriptDir, ".pwd")
	argsFile := filepath.Join(scriptDir, "args.txt")
	if err := os.WriteFile(genesis, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pwd, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid PRIVATE_KEY aborts startup and leaves no temp key files behind.
	out, err := runStartScript(t, map[string]string{
		"TMPDIR":         tmpDir,
		"DATA_DIR":       dataDir,
		"GENESIS":        genesis,
		"PWD_FILE":       pwd,
		"XDC_BIN":        fakeXDC,
		"FAKE_DATA_DIR":  dataDir,
		"FAKE_ARGS_FILE": argsFile,
		"PRIVATE_KEY":    "invalidkey",
	})
	if err == nil {
		t.Fatalf("expected invalid PRIVATE_KEY to fail, output:\n%s", out)
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected temp keyfile cleanup on failure, leftover entries: %v", entries)
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Fatal("XDC runtime should not launch when account import fails")
	}

	// 2. Failed XDC init (even after creating XDC/chaindata) aborts startup
	// without writing the init marker, so fixing genesis and restarting recovers.
	out, err = runStartScript(t, map[string]string{
		"TMPDIR":         tmpDir,
		"DATA_DIR":       dataDir,
		"GENESIS":        genesis,
		"PWD_FILE":       pwd,
		"XDC_BIN":        fakeXDC,
		"FAKE_DATA_DIR":  dataDir,
		"FAKE_ARGS_FILE": argsFile,
		"FAKE_INIT_FAIL": "1",
		"PRIVATE_KEY":    "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	})
	if err == nil {
		t.Fatalf("expected failed XDC init to abort startup, output:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "XDC", "chaindata")); err != nil {
		t.Fatalf("expected fake init to leave chaindata dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, ".genesis-initialized")); err == nil {
		t.Fatal("init marker must not exist after failed XDC init")
	}

	// Restart with fixed genesis and an older unrelated account listed first in
	// `XDC account list`: init must re-run and unlock must pick the originally
	// imported validator account (0xbbbb...), not the older first entry (0xaaaa...).
	out, err = runStartScript(t, map[string]string{
		"TMPDIR":         tmpDir,
		"DATA_DIR":       dataDir,
		"GENESIS":        genesis,
		"PWD_FILE":       pwd,
		"XDC_BIN":        fakeXDC,
		"FAKE_DATA_DIR":  dataDir,
		"FAKE_ARGS_FILE": argsFile,
		"FAKE_INIT_FAIL": "0",
		"FAKE_ACCOUNT_LIST": strings.Join([]string{
			"Account #0: {aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}",
			"Account #1: {bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}",
		}, "\n"),
		"PRIVATE_KEY": "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("expected recovery restart to succeed: %v\noutput:\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dataDir, ".genesis-initialized")); err != nil {
		t.Fatalf("expected init marker after successful recovery: %v", err)
	}
	rawArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read launched args: %v", err)
	}
	args := strings.Split(strings.TrimSpace(string(rawArgs)), "\n")
	unlockIdx := slices.Index(args, "--unlock")
	if unlockIdx < 0 || unlockIdx+1 >= len(args) || args[unlockIdx+1] != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("expected --unlock to select imported validator identity, got args: %v", args)
	}
	ebIdx := slices.Index(args, "--miner-etherbase")
	if ebIdx < 0 || ebIdx+1 >= len(args) || args[ebIdx+1] != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("expected --miner-etherbase to match selected validator wallet, got args: %v", args)
	}
	// Default RPC flags (Decision A4): disabled unless opted in.
	if !slices.Contains(args, "--http=false") || !slices.Contains(args, "--ws=false") {
		t.Fatalf("expected --http=false and --ws=false by default, got args: %v", args)
	}
	if slices.Contains(args, "--http") || slices.Contains(args, "--ws") {
		t.Fatalf("expected HTTP/WS to stay disabled by default, got args: %v", args)
	}

	// 3. Opt-in RPC exposure (Decision A4): ENABLE_RPC=true, ENABLE_WS=true,
	// configurable ALLOWED_ORIGINS and RPC_VHOSTS.
	if err := os.Remove(argsFile); err != nil {
		t.Fatal(err)
	}
	out, err = runStartScript(t, map[string]string{
		"TMPDIR":          tmpDir,
		"DATA_DIR":        dataDir,
		"GENESIS":         genesis,
		"PWD_FILE":        pwd,
		"XDC_BIN":         fakeXDC,
		"FAKE_DATA_DIR":   dataDir,
		"FAKE_ARGS_FILE":  argsFile,
		"ENABLE_RPC":      "true",
		"ENABLE_WS":       "true",
		"ALLOWED_ORIGINS": "https://subnet.example",
		"RPC_VHOSTS":      "rpc.subnet.example",
		"FAKE_ACCOUNT_LIST": strings.Join([]string{
			"Account #0: {aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}",
			"Account #1: {bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}",
		}, "\n"),
	})
	if err != nil {
		t.Fatalf("expected opt-in RPC startup to succeed: %v\noutput:\n%s", err, out)
	}
	rawArgs, err = os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read launched args: %v", err)
	}
	args = strings.Split(strings.TrimSpace(string(rawArgs)), "\n")
	for _, wantPair := range [][2]string{
		{"--http-corsdomain", "https://subnet.example"},
		{"--http-vhosts", "rpc.subnet.example"},
		{"--ws-origins", "https://subnet.example"},
		// The validator account is unlocked, so the listeners stay on
		// loopback unless RPC_ADDR / WS_ADDR name another interface.
		{"--http-addr", "127.0.0.1"},
		{"--ws-addr", "127.0.0.1"},
	} {
		idx := slices.Index(args, wantPair[0])
		if idx < 0 || idx+1 >= len(args) || args[idx+1] != wantPair[1] {
			t.Fatalf("expected %s %s in args, got: %v", wantPair[0], wantPair[1], args)
		}
	}
	if !slices.Contains(args, "--http") || !slices.Contains(args, "--ws") {
		t.Fatalf("expected --http and --ws when opted in, got: %v", args)
	}

	// 4. Legacy datadir recovery: .validator-wallet missing while PRIVATE_KEY is
	// already in keystore (account import fails with "account already exists").
	if err := os.Remove(filepath.Join(dataDir, ".validator-wallet")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(argsFile); err != nil {
		t.Fatal(err)
	}
	out, err = runStartScript(t, map[string]string{
		"TMPDIR":              tmpDir,
		"DATA_DIR":            dataDir,
		"GENESIS":             genesis,
		"PWD_FILE":            pwd,
		"XDC_BIN":             fakeXDC,
		"FAKE_DATA_DIR":       dataDir,
		"FAKE_ARGS_FILE":      argsFile,
		"FAKE_ALREADY_EXISTS": "1",
		"PRIVATE_KEY":         "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"FAKE_ACCOUNT_LIST": strings.Join([]string{
			"Account #0: {aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}",
			"Account #1: {bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}",
		}, "\n"),
	})
	if err != nil {
		t.Fatalf("expected already-imported account recovery to succeed: %v\noutput:\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dataDir, ".validator-wallet")); err != nil {
		t.Fatalf("expected .validator-wallet to be recreated on already-exists recovery: %v", err)
	}
	entries, err = os.ReadDir(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no leftover temp files/dirs after already-exists recovery, got: %v", entries)
	}
}

// The list must exceed the pipe buffer, so that a reader which stops at the
// first match would kill the writer with SIGPIPE.
func TestSubnetStartScriptFindsWalletInLargeKeystore(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "xdcchain")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wallet := strings.Repeat("b", 40)
	for path, content := range map[string]string{
		filepath.Join(dir, "genesis.json"):          "{}",
		filepath.Join(dir, ".pwd"):                  "",
		filepath.Join(dataDir, ".validator-wallet"): wallet,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := runStartScript(t, map[string]string{
		"DATA_DIR":            dataDir,
		"GENESIS":             filepath.Join(dir, "genesis.json"),
		"PWD_FILE":            filepath.Join(dir, ".pwd"),
		"XDC_BIN":             writeFakeXDC(t, dir),
		"FAKE_DATA_DIR":       dataDir,
		"FAKE_ARGS_FILE":      filepath.Join(dir, "args.txt"),
		"FAKE_EXTRA_ACCOUNTS": "20000",
		"EXTIP":               "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("saved wallet not accepted: %v\n%s", err, out)
	}
}
