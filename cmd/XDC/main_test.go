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
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// This test checks that --netrestrict is registered and reaches the node
// configuration, and that an unparsable netrestrict list aborts at startup.
func TestNetrestrictFlag(t *testing.T) {
	const invalidCIDR = `Option "netrestrict": netip.ParsePrefix`

	XDC := runXDC(t, "--netrestrict", "10.0.0.0/8", "dumpconfig")
	XDC.ExpectRegexp(`NetRestrict = \["10\.0\.0\.0/8"\]`)
	XDC.WaitExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit error, have %d want %d", have, want)
	}

	XDC = runXDC(t, "--netrestrict", "not-a-cidr", "dumpconfig")
	if runtime.GOOS == "windows" {
		// cmd/utils.Fatalf writes to stdout on Windows: the SameFile check it
		// uses to choose a stream does not work there.
		XDC.ExpectRegexp(invalidCIDR)
	}
	XDC.WaitExit()
	if have, want := XDC.ExitStatus(), 1; have != want {
		t.Errorf("bad CIDR: exit error, have %d want %d", have, want)
	}
	if runtime.GOOS != "windows" {
		if stderr := XDC.StderrText(); !strings.Contains(stderr, invalidCIDR) {
			t.Errorf("bad CIDR: missing parse error, stderr:\n%s", stderr)
		}
	}
}

// This test checks that --discovery-port is registered and reaches the p2p
// config, while --port keeps the TCP listener on its own port.
func TestDiscoveryPortFlag(t *testing.T) {
	XDC := runXDC(t, "--port", "30333", "--discovery-port", "30344", "dumpconfig")
	// The address fields are adjacent in the dumped [Node.P2P] section, so
	// match them in one regexp: ExpectRegexp reads ahead and cannot resume
	// mid-word.
	XDC.ExpectRegexp(`ListenAddr = ":30333"\r?\nListenQUICAddr = ""\r?\nMaxBrowserPeers = 100\r?\nMaxBrowserPeersPerIP = 8\r?\nDiscAddr = ":30344"`)
	XDC.WaitExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit error, have %d want %d", have, want)
	}
}

// This test checks that --quic.port and --quic.maxbrowsers reach the p2p config.
func TestQUICFlags(t *testing.T) {
	XDC := runXDC(t, "--quic.port", "33444", "--quic.maxbrowsers", "17", "dumpconfig")
	XDC.ExpectRegexp(`ListenQUICAddr = ":33444"\r?\nMaxBrowserPeers = 17\r?\nMaxBrowserPeersPerIP = 8`)
	XDC.WaitExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit error, have %d want %d", have, want)
	}
}

// This test checks that dumpconfig preserves explicit zero browser limits.
func TestQUICZeroBrowserLimitDumpConfig(t *testing.T) {
	XDC := runXDC(t, "--quic.maxbrowsers", "0", "dumpconfig")
	XDC.ExpectRegexp(`MaxBrowserPeers = 0\r?\nMaxBrowserPeersPerIP = 8`)
	XDC.WaitExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit error, have %d want %d", have, want)
	}
}

// This test checks that dumpconfig omits the default LogNoHistory value while
// preserving an explicit disable setting.
func TestDumpConfigLogNoHistory(t *testing.T) {
	XDC := runXDC(t, "dumpconfig")
	_, groups := XDC.ExpectRegexp(`(?s)(.*)`)
	XDC.ExpectExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit error, have %d want %d", have, want)
	}
	if strings.Contains(groups[1], "LogNoHistory =") {
		t.Fatalf("dumpconfig wrote default LogNoHistory value:\n%s", groups[1])
	}

	XDC = runXDC(t, "--history-logs-disable", "dumpconfig")
	XDC.ExpectRegexp(`LogNoHistory = true`)
	XDC.WaitExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit error, have %d want %d", have, want)
	}
}

// This test checks that dumpconfig preserves an explicit unlimited range limit.
func TestRangeLimitZeroDumpConfig(t *testing.T) {
	XDC := runXDC(t, "--rpc-rangelimit", "0", "dumpconfig")
	XDC.ExpectRegexp(`RangeLimit = 0\r?\n`)
	XDC.WaitExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit error, have %d want %d", have, want)
	}
}

// This test checks that dumpconfig keeps the configured password environment
// variable names and never prints the keystore passwords they resolve to.
func TestDumpConfigDoesNotResolvePasswords(t *testing.T) {
	const (
		envVar   = "DUMPCONFIG_TEST_PASSWORD"
		password = "hunter2-secret"
	)
	t.Setenv(envVar, password)

	path := filepath.Join(t.TempDir(), "config.toml")
	config := fmt.Sprintf("[Account]\nPasswords = [%q]\n", envVar)
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	XDC := runXDC(t, "--config", path, "dumpconfig")
	_, groups := XDC.ExpectRegexp(`(?s)(.*)`)
	XDC.ExpectExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit status %d, want %d", have, want)
	}
	out := groups[1]
	if strings.Contains(out, password) {
		t.Errorf("dumpconfig printed the resolved password:\n%s", out)
	}
	if want := fmt.Sprintf(`Passwords = [%q]`, envVar); !strings.Contains(out, want) {
		t.Errorf("dumpconfig does not keep the password environment variable:\n%s", out)
	}
}

const (
	dumpConfigMetricsNote  = "# Note: this config doesn't contain the metrics InfluxDB credentials."
	dumpConfigEndpointNote = "# Note: this config doesn't contain the credentials embedded in the metrics InfluxDB endpoint."
	dumpConfigEthstatsNote = "# Note: this config doesn't contain the ethstats secret."
)

// This test checks that dumpconfig never prints the metrics InfluxDB
// credentials or the ethstats secret, from either the config file or the
// command line flags.
func TestDumpConfigDoesNotPrintCredentials(t *testing.T) {
	const (
		influxUser   = "probe-user"
		influxPass   = "probe-PASS-123"
		influxToken  = "probe-TOKEN-456"
		endpointUser = "endpoint-user"
		endpointPass = "endpoint-PASS-321"
		ethstats     = "mynode@10.0.0.1:8080"
	)
	path := filepath.Join(t.TempDir(), "config.toml")
	config := fmt.Sprintf(`[Metrics]
InfluxDBUsername = %q
InfluxDBPassword = %q
InfluxDBToken = %q
InfluxDBEndpoint = "http://%s:%s@10.0.0.9:8086"

[Ethstats]
URL = "mynode:STATS-SECRET-9@10.0.0.1:8080"
`, influxUser, influxPass, influxToken, endpointUser, endpointPass)
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	XDC := runXDC(t, "--config", path, "dumpconfig")
	_, groups := XDC.ExpectRegexp(`(?s)(.*)`)
	XDC.ExpectExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("config file: exit status %d, want %d\nstderr:\n%s", have, want, XDC.StderrText())
	}
	wantAbsent := []string{influxUser, influxPass, influxToken, endpointUser, endpointPass, "STATS-SECRET-9"}
	checkDumpConfigCredentials(t, "config file", groups[1], wantAbsent, ethstats, "10.0.0.9:8086")

	XDC = runXDC(t,
		"--metrics-influxdb.username", influxUser,
		"--metrics-influxdb.password", influxPass,
		"--metrics-influxdb.token", influxToken,
		"--metrics-influxdb.endpoint", "http://"+endpointUser+":"+endpointPass+"@10.0.0.8:8086",
		"--ethstats", "mynode:STATS-FLAG-SECRET-7@10.0.0.1:8080",
		"dumpconfig")
	_, groups = XDC.ExpectRegexp(`(?s)(.*)`)
	XDC.ExpectExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("flags: exit status %d, want %d\nstderr:\n%s", have, want, XDC.StderrText())
	}
	wantAbsent = []string{influxUser, influxPass, influxToken, endpointUser, endpointPass, "STATS-FLAG-SECRET-7"}
	checkDumpConfigCredentials(t, "flags", groups[1], wantAbsent, ethstats, "10.0.0.8:8086")

	// A scheme-less endpoint is not a valid target for the metrics client, but
	// its userinfo must not leak either.
	XDC = runXDC(t,
		"--metrics-influxdb.password", influxPass,
		"--metrics-influxdb.endpoint", endpointUser+":"+endpointPass+"@10.0.0.10:8086",
		"--ethstats", "mynode:STATS-SCHEMELESS-SECRET-5@10.0.0.1:8080",
		"dumpconfig")
	_, groups = XDC.ExpectRegexp(`(?s)(.*)`)
	XDC.ExpectExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("scheme-less endpoint: exit status %d, want %d\nstderr:\n%s", have, want, XDC.StderrText())
	}
	wantAbsent = []string{influxPass, endpointUser, endpointPass, "STATS-SCHEMELESS-SECRET-5"}
	checkDumpConfigCredentials(t, "scheme-less endpoint", groups[1], wantAbsent, ethstats, "10.0.0.10:8086")

	// A malformed escape makes url.Parse reject the endpoint, but its userinfo
	// must still be stripped without losing the rest of the endpoint.
	XDC = runXDC(t,
		"--metrics-influxdb.password", influxPass,
		"--metrics-influxdb.endpoint", "http://"+endpointUser+":"+endpointPass+"@10.0.0.11:8086/%zz",
		"--ethstats", "mynode:STATS-MALFORMED-SECRET-6@10.0.0.1:8080",
		"dumpconfig")
	_, groups = XDC.ExpectRegexp(`(?s)(.*)`)
	XDC.ExpectExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("malformed endpoint: exit status %d, want %d\nstderr:\n%s", have, want, XDC.StderrText())
	}
	wantAbsent = []string{influxPass, endpointUser, endpointPass, "STATS-MALFORMED-SECRET-6"}
	checkDumpConfigCredentials(t, "malformed endpoint", groups[1], wantAbsent, ethstats, "10.0.0.11:8086/%zz")

	// A "://" in the query of a scheme-less endpoint must not hide the
	// userinfo from the malformed-endpoint fallback.
	XDC = runXDC(t,
		"--metrics-influxdb.password", influxPass,
		"--metrics-influxdb.endpoint", endpointUser+":"+endpointPass+"@10.0.0.12:8086/%zz?next=http://example.com",
		"--ethstats", "mynode:STATS-QUERY-SECRET-8@10.0.0.1:8080",
		"dumpconfig")
	_, groups = XDC.ExpectRegexp(`(?s)(.*)`)
	XDC.ExpectExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("scheme-less endpoint with query scheme: exit status %d, want %d\nstderr:\n%s", have, want, XDC.StderrText())
	}
	wantAbsent = []string{influxPass, endpointUser, endpointPass, "STATS-QUERY-SECRET-8"}
	checkDumpConfigCredentials(t, "scheme-less endpoint with query scheme", groups[1], wantAbsent, ethstats, "10.0.0.12:8086/%zz?next=http://example.com")
}

// This test checks that dumpconfig announces a removed ethstats secret only
// when the configured URL carried one, and does not announce the default
// InfluxDB credentials on every dump.
func TestDumpConfigNotesOnlyForRemovedSecrets(t *testing.T) {
	XDC := runXDC(t, "--ethstats", "mynode@10.0.0.1:8080", "dumpconfig")
	_, groups := XDC.ExpectRegexp(`(?s)(.*)`)
	XDC.ExpectExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit status %d, want %d\nstderr:\n%s", have, want, XDC.StderrText())
	}
	out := groups[1]
	if !strings.Contains(out, `URL = "mynode@10.0.0.1:8080"`) {
		t.Errorf("dumpconfig does not keep the secret-less ethstats URL:\n%s", out)
	}
	if strings.Contains(out, dumpConfigEthstatsNote) {
		t.Errorf("dumpconfig announces an omitted ethstats secret for a URL without one:\n%s", out)
	}
	if strings.Contains(out, dumpConfigMetricsNote) {
		t.Errorf("dumpconfig announces the omitted default InfluxDB credentials:\n%s", out)
	}
	for _, field := range []string{"InfluxDBUsername", "InfluxDBPassword", "InfluxDBToken"} {
		if strings.Contains(out, field) {
			t.Errorf("dumpconfig kept the default %s field:\n%s", field, out)
		}
	}
}

// This test checks the stripping against the URL shapes the ethstats client
// accepts, see ethstats.parseEthstatsURL.
func TestStripEthstatsSecret(t *testing.T) {
	tests := []struct{ url, want string }{
		{"node:secret@10.0.0.1:8080", "node@10.0.0.1:8080"},
		{"node:se:cret@10.0.0.1:8080", "node:se:@10.0.0.1:8080"},
		{"node:sec@ret@10.0.0.1:8080", "node@10.0.0.1:8080"},
		{"node@10.0.0.1:8080", "node@10.0.0.1:8080"},
		{"node:@10.0.0.1:8080", "node@10.0.0.1:8080"},
		{"10.0.0.1:8080", "10.0.0.1:8080"},
		{"node:secret@", "node@"},
		{"", ""},
	}
	for _, test := range tests {
		if have := stripEthstatsSecret(test.url); have != test.want {
			t.Errorf("stripEthstatsSecret(%q) = %q, want %q", test.url, have, test.want)
		}
	}
}

// This test checks the endpoint stripping against the forms url.Parse sees
// with and without a scheme.
func TestStripEndpointCredentials(t *testing.T) {
	tests := []struct{ endpoint, want string }{
		{"http://user:pass@10.0.0.9:8086", "http://10.0.0.9:8086"},
		{"https://user:pass@10.0.0.9:8086/path", "https://10.0.0.9:8086/path"},
		{"http://user@10.0.0.9:8086", "http://10.0.0.9:8086"},
		{"user:pass@10.0.0.9:8086", "10.0.0.9:8086"},
		{"user:pass@10.0.0.9:8086/path", "10.0.0.9:8086/path"},
		{"http://10.0.0.9:8086", "http://10.0.0.9:8086"},
		{"10.0.0.9:8086", "10.0.0.9:8086"},
		{"http://user:pass@10.0.0.9:8086/%zz", "http://10.0.0.9:8086/%zz"},
		{"user:pass@10.0.0.9:8086/%zz", "10.0.0.9:8086/%zz"},
		{"http://user:pass@10.0.0.9:8086?x=http://10.0.0.8/%zz", "http://10.0.0.9:8086?x=http://10.0.0.8/%zz"},
		{"user:pass@10.0.0.9:8086?next=http://example.com", "10.0.0.9:8086?next=http://example.com"},
		{"user:pass@10.0.0.9:8086/%zz?next=http://example.com", "10.0.0.9:8086/%zz?next=http://example.com"},
		{"//user:pass@10.0.0.9:8086", "//10.0.0.9:8086"},
		{"//user:pass@10.0.0.9:8086/%zz", "//10.0.0.9:8086/%zz"},
		{"http://10.0.0.9:8086/%zz", "http://10.0.0.9:8086/%zz"},
		{"", ""},
	}
	for _, test := range tests {
		if have := stripEndpointCredentials(test.endpoint); have != test.want {
			t.Errorf("stripEndpointCredentials(%q) = %q, want %q", test.endpoint, have, test.want)
		}
	}
}

// checkDumpConfigCredentials asserts that the dump output carries none of the
// secrets, keeps the ethstats and InfluxDB hosts, omits the credential fields
// entirely, and carries each omission note exactly once.
func checkDumpConfigCredentials(t *testing.T, source, out string, secrets []string, wantHost, wantEndpoint string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Errorf("%s: dumpconfig printed %q:\n%s", source, secret, out)
		}
	}
	if !strings.Contains(out, wantHost) {
		t.Errorf("%s: dumpconfig does not keep the ethstats host %q:\n%s", source, wantHost, out)
	}
	if !strings.Contains(out, wantEndpoint) {
		t.Errorf("%s: dumpconfig does not keep the InfluxDB endpoint host %q:\n%s", source, wantEndpoint, out)
	}
	for _, field := range []string{"InfluxDBUsername", "InfluxDBPassword", "InfluxDBToken"} {
		if strings.Contains(out, field) {
			t.Errorf("%s: dumpconfig still contains the %s field:\n%s", source, field, out)
		}
	}
	for _, note := range []string{dumpConfigMetricsNote, dumpConfigEndpointNote, dumpConfigEthstatsNote} {
		if count := strings.Count(out, note); count != 1 {
			t.Errorf("%s: dumpconfig printed %q %d times, want once:\n%s", source, note, count, out)
		}
	}
}

// This test checks that the environment variable names in [Account] Passwords
// are resolved on the node startup path: a config-file unlock must work without
// --unlock or --password.
func TestStartupResolvesPasswordEnvs(t *testing.T) {
	const (
		envVar   = "XDC_TEST_UNLOCK_PASSWORD"
		password = "foobar" // password of the f466859e... keystore fixture
	)
	t.Setenv(envVar, password)

	datadir := tmpDatadirWithKeystore(t)
	path := filepath.Join(datadir, "config.toml")
	config := fmt.Sprintf("[Account]\nUnlocks = [\"f466859ead1932d743d622cb74fc058882e8648a\"]\nPasswords = [%q]\n", envVar)
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	XDC := runXDC(t,
		"--nat", "none", "--nodiscover", "--maxpeers", "0", "--port", "0", "--nousb", "--ipcdisable",
		"--datadir", datadir, "--config", path,
		"console", "--exec", "loadScript('testdata/empty.js')")
	// Closing stdin makes a fallback to the interactive password prompt fail
	// instead of blocking until the test times out.
	XDC.CloseStdin()
	XDC.WaitExit()
	if have, want := XDC.ExitStatus(), 0; have != want {
		t.Fatalf("exit status %d, want %d\nstderr:\n%s", have, want, XDC.StderrText())
	}
	if stderr := XDC.StderrText(); !strings.Contains(stderr, "Unlocked account") {
		t.Errorf("account was not unlocked, stderr:\n%s", stderr)
	}
}

// This test checks how the [Account] Passwords environment variable names are
// expanded: comma separated values are split, surrounding whitespace is trimmed
// and entries naming an unset variable are dropped.
func TestResolvePasswordEnvs(t *testing.T) {
	const (
		single = "XDC_TEST_RESOLVE_SINGLE"
		multi  = "XDC_TEST_RESOLVE_MULTI"
	)
	t.Setenv(single, "s3cret")
	t.Setenv(multi, "first, second ,, third")

	tests := []struct {
		name string
		envs []string
		want []string
	}{
		{name: "nil", envs: nil, want: []string{}},
		{name: "empty and whitespace", envs: []string{"", "   "}, want: []string{}},
		{name: "single value", envs: []string{single}, want: []string{"s3cret"}},
		{name: "comma separated and trimmed", envs: []string{multi}, want: []string{"first", "second", "third"}},
		{name: "unset variable is dropped", envs: []string{"XDC_TEST_RESOLVE_UNSET"}, want: []string{}},
		{name: "mixed", envs: []string{single, "XDC_TEST_RESOLVE_UNSET", multi}, want: []string{"s3cret", "first", "second", "third"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if have := resolvePasswordEnvs(tt.envs); !slices.Equal(have, tt.want) {
				t.Errorf("resolvePasswordEnvs(%q) = %q, want %q", tt.envs, have, tt.want)
			}
		})
	}
}
