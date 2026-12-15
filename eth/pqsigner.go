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
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts/pqkeystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsigner"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/node"
)

// pqSignerDir is the data-directory folder of the slashing-protection logs.
const pqSignerDir = "pqsigner"

// openPQSigner loads the post-quantum consensus key named by
// config.PQKeystore and opens its slashing-protection log. It returns nil,
// nil when no key is configured.
func openPQSigner(stack *node.Node, config *ethconfig.Config) (*pqsigner.Signer, error) {
	if config.PQKeystore == "" {
		return nil, nil
	}
	if config.PQPasswordFile == "" {
		return nil, errors.New("--pq.keystore needs --pq.password")
	}
	pw, err := os.ReadFile(config.PQPasswordFile)
	if err != nil {
		return nil, fmt.Errorf("read PQ password file: %w", err)
	}
	// Same convention as --password: the first line is the password.
	password := strings.TrimRight(strings.SplitN(string(pw), "\n", 2)[0], "\r")

	start := time.Now()
	key, info, err := pqkeystore.Load(config.PQKeystore, password)
	if err != nil {
		return nil, fmt.Errorf("load PQ key %s: %w", config.PQKeystore, err)
	}
	signer, err := pqsigner.Open(key, stack.ResolvePath(pqSignerDir))
	if err != nil {
		return nil, err
	}
	if info.Address != (common.Address{}) && config.Miner.Etherbase != (common.Address{}) && info.Address != config.Miner.Etherbase {
		log.Warn("PQ key file names a different masternode than the etherbase", "key", info.Address, "etherbase", config.Miner.Etherbase)
	}
	log.Info("Loaded post-quantum consensus key (inactive until the PQ fork)",
		"pubkey", common.Bytes2Hex(key.PublicKey.Bytes()[:9])+"…",
		"height", key.Height, "remaining", signer.Remaining(), "elapsed", common.PrettyDuration(time.Since(start)))
	return signer, nil
}
