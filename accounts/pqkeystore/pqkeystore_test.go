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

package pqkeystore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto/pq/xmss"
)

func TestStoreLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pq.json")
	sk, err := xmss.GenerateKey(5)
	if err != nil {
		t.Fatal(err)
	}
	addr := common.HexToAddress("0x00000000000000000000000000000000000000aa")
	if err := Store(path, sk, addr, "pw", keystore.LightScryptN, keystore.LightScryptP); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0600 {
		t.Fatalf("key file mode %v, want 0600", st.Mode().Perm())
	}
	if err := Store(path, sk, addr, "pw", keystore.LightScryptN, keystore.LightScryptP); err == nil {
		t.Fatal("overwriting an existing key file must fail")
	}

	info, err := ReadInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Address != addr || !info.PublicKey.Equal(&sk.PublicKey) {
		t.Fatal("info mismatch")
	}

	if _, _, err := Load(path, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}

	loaded, _, err := Load(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := sk.Sign(9, []byte("m"))
	b, err := loaded.Sign(9, []byte("m"))
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("loaded key signs differently: %v", err)
	}

	// Without a tree cache the tree is rebuilt and the cache recreated.
	os.Remove(path + TreeSuffix)
	loaded, _, err = Load(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + TreeSuffix); err != nil {
		t.Fatal("tree cache not recreated")
	}
	if b, _ := loaded.Sign(9, []byte("m")); !bytes.Equal(a, b) {
		t.Fatal("rebuilt key signs differently")
	}

	// A corrupt cache falls back to a rebuild.
	if err := os.WriteFile(path+TreeSuffix, []byte("garbage"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(path, "pw"); err != nil {
		t.Fatalf("corrupt cache not recovered: %v", err)
	}
}
