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

package nat

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// This test checks that autodisc doesn't hang and returns
// consistent results when multiple goroutines call its methods
// concurrently.
func TestAutoDiscRace(t *testing.T) {
	ad := startautodisc("thing", func() Interface {
		time.Sleep(500 * time.Millisecond)
		return ExtIP{33, 44, 55, 66}
	})

	// Spawn a few concurrent calls to ad.ExternalIP.
	type rval struct {
		ip  net.IP
		err error
	}
	results := make(chan rval, 50)
	for i := 0; i < cap(results); i++ {
		go func() {
			ip, err := ad.ExternalIP()
			results <- rval{ip, err}
		}()
	}

	// Check that they all return the correct result within the deadline.
	deadline := time.After(2 * time.Second)
	for i := 0; i < cap(results); i++ {
		select {
		case <-deadline:
			t.Fatal("deadline exceeded")
		case rval := <-results:
			if rval.err != nil {
				t.Errorf("result %d: unexpected error: %v", i, rval.err)
			}
			wantIP := net.IP{33, 44, 55, 66}
			if !rval.ip.Equal(wantIP) {
				t.Errorf("result %d: got IP %v, want %v", i, rval.ip, wantIP)
			}
		}
	}
}

func TestExtIPAddMappingDefaultPort(t *testing.T) {
	ip := ExtIP(net.ParseIP("203.0.113.1"))
	for _, ext := range []Interface{ip, &ip} {
		port, err := ext.AddMapping("tcp", 0, 30303, "test", time.Minute)
		if err != nil {
			t.Fatalf("AddMapping failed: %v", err)
		}
		if port != 30303 {
			t.Fatalf("got port %d, want 30303", port)
		}
		port, err = ext.AddMapping("tcp", 30304, 30303, "test", time.Minute)
		if err != nil {
			t.Fatalf("AddMapping with explicit port failed: %v", err)
		}
		if port != 30304 {
			t.Fatalf("got port %d, want 30304", port)
		}
	}
}

// stun should work well
func TestParseStun(t *testing.T) {
	testcases := []struct {
		natStr string
		want   *stun
	}{
		{"stun", &stun{serverList: parseSTUNServers(stunDefaultServers)}},
		{"stun:203.0.113.1", &stun{serverList: []string{"203.0.113.1"}}},
		{"stun:2001:db8::1", &stun{serverList: []string{"2001:db8::1"}}},
		{"stun:1.2.3.4:1234", &stun{serverList: []string{"1.2.3.4:1234"}}},
		{"stun:[2001:db8::1]:3478", &stun{serverList: []string{"[2001:db8::1]:3478"}}},
	}

	for _, tc := range testcases {
		nat, err := Parse(tc.natStr)
		if err != nil {
			t.Fatalf("should no err, but get %v", err)
		}
		stun := nat.(*stun)
		assert.Equal(t, tc.want.serverList, stun.serverList)
	}
}

func TestParseInvalidSTUN(t *testing.T) {
	for _, spec := range []string{"stun:", "stun::3478", "stun:1.2.3.4:0", "stun:1.2.3.4:abc"} {
		if _, err := Parse(spec); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", spec)
		}
	}
}

func TestParseSTUNServers(t *testing.T) {
	input := "\n1.2.3.4:3478\n  \n\t\n[2001:db8::1]:3478\n"
	want := []string{"1.2.3.4:3478", "[2001:db8::1]:3478"}
	assert.Equal(t, want, parseSTUNServers(input))
}
