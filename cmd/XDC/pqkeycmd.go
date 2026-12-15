// Copyright 2026 The XDPoSChain Authors
// This file is part of XDPoSChain.
//
// XDPoSChain is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// XDPoSChain is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with XDPoSChain. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/accounts/pqkeystore"
	"github.com/XinFinOrg/XDPoSChain/cmd/utils"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto/pq/xmss"
	"github.com/urfave/cli/v2"
)

var (
	pqHeightFlag = &cli.IntFlag{
		Name:  "height",
		Usage: "XMSS tree height: the key has 2^height one-time leaves, 3 per consensus round (20 ≈ 8 days of 2 s rounds)",
		Value: 20,
	}
	pqAddressFlag = &cli.StringFlag{
		Name:  "address",
		Usage: "Masternode (candidate) address the key is for; recorded in the key file for reference",
	}

	pqkeyCommand = &cli.Command{
		Name:  "pqkey",
		Usage: "Manage the post-quantum (XMSS) consensus key",
		Description: `
The post-quantum consensus key is a stateful XMSS key: each one-time leaf may
sign only one message. The node tracks used leaves in a slashing-protection log
in its data directory. Never run one key file on two nodes, and never restore a
key file onto a node that lacks its protection log.`,
		Subcommands: []*cli.Command{
			{
				Name:      "new",
				Usage:     "Generate a new XMSS consensus key file",
				ArgsUsage: "<keyfile>",
				Action:    pqkeyNew,
				Flags:     []cli.Flag{pqHeightFlag, pqAddressFlag, utils.PQPasswordFileFlag, utils.LightKDFFlag},
				Description: `
    XDC pqkey new [--height 20] [--address 0x...] [--pq.password file] <keyfile>

Generates a key and writes the encrypted key file plus "<keyfile>.tree", the
public node cache. Generation takes about a minute for height 20 on 8 cores.`,
			},
			{
				Name:      "inspect",
				Usage:     "Print the public key of an XMSS consensus key file",
				ArgsUsage: "<keyfile>",
				Action:    pqkeyInspect,
			},
		},
	}
)

func pqkeyNew(ctx *cli.Context) error {
	path := ctx.Args().First()
	if path == "" || ctx.Args().Len() > 1 {
		utils.Fatalf("usage: XDC pqkey new [options] <keyfile>")
	}
	height := ctx.Int(pqHeightFlag.Name)
	if height < xmss.MinHeight || height > xmss.MaxHeight {
		utils.Fatalf("--height must be between %d and %d", xmss.MinHeight, xmss.MaxHeight)
	}
	var addr common.Address
	if s := ctx.String(pqAddressFlag.Name); s != "" {
		if !common.IsHexAddress(s) {
			utils.Fatalf("invalid --address %q", s)
		}
		addr = common.HexToAddress(s)
	}
	var password string
	if file := ctx.String(utils.PQPasswordFileFlag.Name); file != "" {
		blob, err := os.ReadFile(file)
		if err != nil {
			utils.Fatalf("Failed to read password file: %v", err)
		}
		password = strings.TrimRight(strings.SplitN(string(blob), "\n", 2)[0], "\r")
	} else {
		password = getPassPhrase("Your new PQ key is locked with a password. Please give a password. Do not forget this password.", true, 0, nil)
	}
	scryptN, scryptP := keystore.StandardScryptN, keystore.StandardScryptP
	if ctx.Bool(utils.LightKDFFlag.Name) {
		scryptN, scryptP = keystore.LightScryptN, keystore.LightScryptP
	}

	start := time.Now()
	fmt.Printf("Generating XMSS key with 2^%d leaves...\n", height)
	sk, err := xmss.GenerateKey(height)
	if err != nil {
		utils.Fatalf("Failed to generate key: %v", err)
	}
	if err := pqkeystore.Store(path, sk, addr, password, scryptN, scryptP); err != nil {
		utils.Fatalf("Failed to store key: %v", err)
	}
	fmt.Printf("Generated in %v\n", common.PrettyDuration(time.Since(start)))
	printPQKey(path, &sk.PublicKey, addr)
	return nil
}

func pqkeyInspect(ctx *cli.Context) error {
	path := ctx.Args().First()
	if path == "" {
		utils.Fatalf("usage: XDC pqkey inspect <keyfile>")
	}
	info, err := pqkeystore.ReadInfo(path)
	if err != nil {
		utils.Fatalf("%v", err)
	}
	printPQKey(path, info.PublicKey, info.Address)
	return nil
}

func printPQKey(path string, pk *xmss.PublicKey, addr common.Address) {
	fmt.Printf("Key file:   %s\n", path)
	fmt.Printf("Scheme:     %s, height %d (%d leaves, %d bytes per signature)\n", pqkeystore.Scheme, pk.Height, pk.Leaves(), xmss.SignatureSize(pk.Height))
	fmt.Printf("Public key: 0x%x\n", pk.Bytes())
	if addr != (common.Address{}) {
		fmt.Printf("Masternode: %s\n", addr.Hex())
	}
}
