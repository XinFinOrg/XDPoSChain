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

package eth

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/accounts/pqkeystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsigner"
	"github.com/XinFinOrg/XDPoSChain/crypto/pq/xmss"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/node"
)

func TestOpenPQSigner(t *testing.T) {
	dir := t.TempDir()
	stack, err := node.New(&node.Config{DataDir: filepath.Join(dir, "data"), Name: "XDC"})
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()

	// No key configured: nothing to do.
	if s, err := openPQSigner(stack, &ethconfig.Config{}); s != nil || err != nil {
		t.Fatalf("unconfigured: %v, %v", s, err)
	}

	sk, err := xmss.GenerateKey(4)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "pq.json")
	if err := pqkeystore.Store(keyPath, sk, common.Address{}, "secret", keystore.LightScryptN, keystore.LightScryptP); err != nil {
		t.Fatal(err)
	}
	if _, err := openPQSigner(stack, &ethconfig.Config{PQKeystore: keyPath}); err == nil {
		t.Fatal("missing password file accepted")
	}
	pwPath := filepath.Join(dir, "pw")
	os.WriteFile(pwPath, []byte("secret\nignored second line\n"), 0600)

	s, err := openPQSigner(stack, &ethconfig.Config{PQKeystore: keyPath, PQPasswordFile: pwPath})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.PublicKey().Equal(&sk.PublicKey) {
		t.Fatal("wrong key loaded")
	}
	if _, err := os.Stat(pqsigner.LogPath(stack.ResolvePath(pqSignerDir), &sk.PublicKey)); err != nil {
		t.Fatalf("protection log not created in the data directory: %v", err)
	}
}
