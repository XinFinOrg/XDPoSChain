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

package tracers

import (
	"encoding/json"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

type signalWriteConn struct {
	net.Conn
	writes chan<- struct{}
}

func (c *signalWriteConn) Write(p []byte) (int, error) {
	select {
	case c.writes <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func TestTraceChainSubscriptionWaitsForActivation(t *testing.T) {
	accounts := newAccounts(2)
	genesis := &core.Genesis{
		Config: &params.ChainConfig{
			ChainID:        big.NewInt(1338),
			HomesteadBlock: new(big.Int),
			Ethash:         new(params.EthashConfig),
		},
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
			accounts[1].addr: {Balance: big.NewInt(params.Ether)},
		},
	}
	signer := types.HomesteadSigner{}
	backend := newTestBackend(t, 2, genesis, func(i int, b *core.BlockGen) {
		tx, _ := types.SignTx(types.NewTransaction(uint64(i), accounts[1].addr, big.NewInt(1000), params.TxGas, b.BaseFee(), nil), signer, accounts[0].key)
		b.AddTx(tx)
	})
	defer backend.teardown()

	var refs atomic.Uint32
	backend.refHook = func() { refs.Add(1) }
	server := rpc.NewServer()
	defer server.Stop()
	if err := server.RegisterName("debug", NewAPI(backend)); err != nil {
		t.Fatal(err)
	}

	t.Run("results arrive after subscription id", func(t *testing.T) {
		refs.Store(0)
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		if err := clientConn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		writes := make(chan struct{}, 1)
		go server.ServeCodec(rpc.NewCodec(&signalWriteConn{Conn: serverConn, writes: writes}), 0)

		request := map[string]interface{}{
			"id":      1,
			"method":  "debug_subscribe",
			"jsonrpc": "2.0",
			"params":  []interface{}{"traceChain", 0, 2, nil},
		}
		if err := json.NewEncoder(clientConn).Encode(&request); err != nil {
			t.Fatalf("could not create subscription: %v", err)
		}
		select {
		case <-writes:
		case <-time.After(5 * time.Second):
			t.Fatal("subscription response was not written")
		}
		time.Sleep(100 * time.Millisecond)
		if got := refs.Load(); got != 0 {
			t.Fatalf("traceChain loaded %d states before the subscription response was read", got)
		}

		dec := json.NewDecoder(clientConn)
		var response struct {
			ID     json.RawMessage `json:"id"`
			Result string          `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := dec.Decode(&response); err != nil {
			t.Fatalf("could not decode subscription response: %v", err)
		}
		if string(response.ID) != "1" {
			t.Fatalf("first message id = %s, want 1", response.ID)
		}
		if len(response.Error) != 0 && string(response.Error) != "null" {
			t.Fatalf("subscription failed: %s", response.Error)
		}
		if response.Result == "" {
			t.Fatal("subscription response has no id")
		}
		for block := uint64(1); block <= 2; block++ {
			var notification struct {
				Method string `json:"method"`
				Params struct {
					Subscription string `json:"subscription"`
					Result       struct {
						Block hexutil.Uint64 `json:"block"`
					} `json:"result"`
				} `json:"params"`
			}
			if err := dec.Decode(&notification); err != nil {
				t.Fatalf("could not decode notification for block %d: %v", block, err)
			}
			if notification.Method != "debug_subscription" {
				t.Fatalf("notification method = %q, want debug_subscription", notification.Method)
			}
			if notification.Params.Subscription != response.Result {
				t.Fatalf("notification subscription = %q, want %q", notification.Params.Subscription, response.Result)
			}
			if got := uint64(notification.Params.Result.Block); got != block {
				t.Fatalf("notification block = %d, want %d", got, block)
			}
		}
		if refs.Load() == 0 {
			t.Fatal("traceChain did not trace any state")
		}
	})

	t.Run("failed confirmation does not start tracing", func(t *testing.T) {
		refs.Store(0)
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		if err := clientConn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		writes := make(chan struct{}, 1)
		serverDone := make(chan struct{})
		go func() {
			server.ServeCodec(rpc.NewCodec(&signalWriteConn{Conn: serverConn, writes: writes}), 0)
			close(serverDone)
		}()

		request := map[string]interface{}{
			"id":      1,
			"method":  "debug_subscribe",
			"jsonrpc": "2.0",
			"params":  []interface{}{"traceChain", 0, 2, nil},
		}
		if err := json.NewEncoder(clientConn).Encode(&request); err != nil {
			t.Fatalf("could not create subscription: %v", err)
		}
		select {
		case <-writes:
		case <-time.After(5 * time.Second):
			t.Fatal("subscription response was not written")
		}
		time.Sleep(100 * time.Millisecond)
		if got := refs.Load(); got != 0 {
			t.Fatalf("traceChain loaded %d states before the subscription response was read", got)
		}
		clientConn.Close()
		select {
		case <-serverDone:
		case <-time.After(5 * time.Second):
			t.Fatal("server did not close the connection after the failed confirmation write")
		}
		time.Sleep(100 * time.Millisecond)
		if got := refs.Load(); got != 0 {
			t.Fatalf("traceChain loaded %d states after the subscription confirmation failed", got)
		}
	})
}
