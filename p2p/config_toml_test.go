// Copyright 2025 The go-ethereum Authors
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

package p2p

import (
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/p2p/nat"
	"github.com/naoina/toml"
)

var testTOMLConfig = toml.Config{
	NormFieldName: func(_ reflect.Type, key string) string { return key },
	FieldToKey:    func(_ reflect.Type, field string) string { return field },
}

type configTOMLWrapper struct {
	P2P Config
}

func TestConfigTOMLNAT(t *testing.T) {
	tests := []struct {
		name    string
		nat     nat.Interface
		wantKey string
		wantNAT func(nat.Interface) bool
	}{
		{
			name:    "disabled",
			nat:     nil,
			wantKey: `NAT = "none"`,
			wantNAT: func(n nat.Interface) bool { return n == nil },
		},
		{
			name:    "extip",
			nat:     nat.ExtIP(net.ParseIP("203.0.113.1")),
			wantKey: `NAT = "extip:203.0.113.1"`,
			wantNAT: func(n nat.Interface) bool {
				ip, ok := n.(nat.ExtIP)
				return ok && net.IP(ip).Equal(net.ParseIP("203.0.113.1"))
			},
		},
		{
			name:    "stun",
			nat:     mustParseNAT(t, "stun:203.0.113.1:3478"),
			wantKey: `NAT = "stun:203.0.113.1:3478"`,
			wantNAT: func(n nat.Interface) bool { return n != nil && n.String() == "stun:203.0.113.1:3478" },
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := testTOMLConfig.Marshal(configTOMLWrapper{P2P: Config{NAT: test.nat}})
			if err != nil {
				t.Fatalf("marshal failed: %v", err)
			}
			if !strings.Contains(string(data), test.wantKey) {
				t.Fatalf("output %q does not contain %q", data, test.wantKey)
			}

			cfg := configTOMLWrapper{P2P: Config{NAT: nat.Any()}}
			if err := testTOMLConfig.Unmarshal(data, &cfg); err != nil {
				t.Fatalf("unmarshal failed: %v", err)
			}
			if !test.wantNAT(cfg.P2P.NAT) {
				t.Fatalf("decoded NAT = %#v", cfg.P2P.NAT)
			}
		})
	}
}

type customNAT struct{}

func (customNAT) AddMapping(string, int, int, string, time.Duration) (uint16, error) {
	return 0, nil
}
func (customNAT) DeleteMapping(string, int, int) error { return nil }
func (customNAT) ExternalIP() (net.IP, error)          { return nil, nil }
func (customNAT) String() string                       { return "custom" }

func TestConfigTOMLNATRejectsUnknownImplementation(t *testing.T) {
	_, err := testTOMLConfig.Marshal(configTOMLWrapper{P2P: Config{NAT: customNAT{}}})
	if err == nil || !strings.Contains(err.Error(), "cannot be marshaled") {
		t.Fatalf("marshal error = %v, want cannot be marshaled", err)
	}
}

func mustParseNAT(t *testing.T, spec string) nat.Interface {
	t.Helper()
	n, err := nat.Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
