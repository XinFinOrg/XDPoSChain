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

// Package pqkeystore stores a masternode's post-quantum (XMSS) consensus key
// in a password-encrypted JSON file.
//
// The secret seeds are encrypted with the same scrypt + AES-128-CTR scheme as
// the ECDSA keystore (accounts/keystore, version 3). The XMSS node tree is
// public data and is cached unencrypted in "<keyfile>.tree", so a restart
// does not have to rebuild it (about a minute for a height-20 tree on 8
// cores).
//
// The file holds no signing state. Which leaves were used is tracked by the
// slashing-protection log (consensus/XDPoS/pqsigner), which lives in the
// node's data directory. Copying this key file to a second machine without
// that log is how leaves get reused; never run one key on two nodes.
package pqkeystore

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto/pq/xmss"
)

const (
	fileVersion = 1
	// Scheme names the signature scheme and parameters in the key file.
	Scheme = "xmss-sha2-256-w16"
	// TreeSuffix is appended to the key file path to name the tree cache.
	TreeSuffix = ".tree"
)

type keyFileJSON struct {
	Version int    `json:"version"`
	Scheme  string `json:"scheme"`
	Height  int    `json:"height"`
	// Address is the masternode (candidate) address this key is meant for.
	// It is informational: the binding is made on chain by registration.
	Address string              `json:"address,omitempty"`
	PubKey  string              `json:"pubkey"`
	Crypto  keystore.CryptoJSON `json:"crypto"`
}

// Info describes a key file without decrypting it.
type Info struct {
	Address   common.Address
	PublicKey *xmss.PublicKey
}

// Store encrypts sk with password and writes it to path, then writes the tree
// cache. It refuses to overwrite an existing key file: replacing a stateful
// key by accident loses it, and restoring an older copy invites leaf reuse.
func Store(path string, sk *xmss.PrivateKey, addr common.Address, password string, scryptN, scryptP int) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("pqkeystore: %s already exists", path)
	}
	cj, err := keystore.EncryptDataV3(sk.MarshalSecret(), []byte(password), scryptN, scryptP)
	if err != nil {
		return err
	}
	kf := keyFileJSON{
		Version: fileVersion,
		Scheme:  Scheme,
		Height:  sk.Height,
		PubKey:  hex.EncodeToString(sk.PublicKey.Bytes()),
		Crypto:  cj,
	}
	if addr != (common.Address{}) {
		kf.Address = addr.Hex()
	}
	blob, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := writeFileAtomic(path, 0600, func(f *os.File) error {
		_, err := f.Write(blob)
		return err
	}); err != nil {
		return err
	}
	return writeTree(path+TreeSuffix, sk)
}

// ReadInfo returns the public part of a key file.
func ReadInfo(path string) (*Info, error) {
	kf, err := readKeyFile(path)
	if err != nil {
		return nil, err
	}
	return kf.info()
}

// Load decrypts the key file and attaches its node tree, from the cache when
// it is present and matches, otherwise by rebuilding it (and refreshing the
// cache). The rebuilt tree is checked against the public root.
func Load(path, password string) (*xmss.PrivateKey, *Info, error) {
	kf, err := readKeyFile(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := kf.info()
	if err != nil {
		return nil, nil, err
	}
	secret, err := keystore.DecryptDataV3(kf.Crypto, password)
	if err != nil {
		return nil, nil, err
	}
	sk, err := xmss.UnmarshalSecret(secret)
	if err != nil {
		return nil, nil, err
	}
	if !sk.PublicKey.Equal(info.PublicKey) {
		return nil, nil, errors.New("pqkeystore: decrypted key does not match the file's public key")
	}
	treePath := path + TreeSuffix
	if f, err := os.Open(treePath); err == nil {
		err = sk.LoadTree(bufio.NewReaderSize(f, 1<<20))
		f.Close()
		if err == nil {
			return sk, info, nil
		}
	}
	sk.BuildTree()
	if !sk.VerifyTree() {
		return nil, nil, errors.New("pqkeystore: rebuilt tree does not match the public root")
	}
	// A failed cache write only costs a rebuild next time.
	_ = writeTree(treePath, sk)
	return sk, info, nil
}

func readKeyFile(path string) (*keyFileJSON, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf keyFileJSON
	if err := json.Unmarshal(blob, &kf); err != nil {
		return nil, fmt.Errorf("pqkeystore: %s: %w", path, err)
	}
	if kf.Version != fileVersion {
		return nil, fmt.Errorf("pqkeystore: unsupported version %d", kf.Version)
	}
	if kf.Scheme != Scheme {
		return nil, fmt.Errorf("pqkeystore: unsupported scheme %q", kf.Scheme)
	}
	return &kf, nil
}

func (kf *keyFileJSON) info() (*Info, error) {
	raw, err := hex.DecodeString(kf.PubKey)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: bad pubkey: %w", err)
	}
	pk, err := xmss.ParsePublicKey(raw)
	if err != nil {
		return nil, err
	}
	if pk.Height != kf.Height {
		return nil, errors.New("pqkeystore: height does not match the public key")
	}
	info := &Info{PublicKey: pk}
	if kf.Address != "" {
		if !common.IsHexAddress(kf.Address) {
			return nil, fmt.Errorf("pqkeystore: bad address %q", kf.Address)
		}
		info.Address = common.HexToAddress(kf.Address)
	}
	return info, nil
}

func writeTree(path string, sk *xmss.PrivateKey) error {
	return writeFileAtomic(path, 0644, func(f *os.File) error {
		w := bufio.NewWriterSize(f, 1<<20)
		if err := sk.WriteTree(w); err != nil {
			return err
		}
		return w.Flush()
	})
}

// writeFileAtomic writes through a temporary file, syncs it and renames it
// into place, so a crash never leaves a half-written file at path.
func writeFileAtomic(path string, perm os.FileMode, write func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
