// Copyright 2023 The go-ethereum Authors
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

package forks

import "fmt"

// Fork is a numerical identifier of specific network upgrades (forks).
type Fork int

// The order below is a naming registry for the fork labels returned by String:
// it carries no consensus meaning. The order CheckConfigForkOrder enforces is
// chainConfigForkOrderFields in params/config_backfill.go, plus the extra
// pairings in chainConfigForkOrderSpecialCaseRules: the Gas50x and Gas2500x
// placements, which have no linear slot there, the tipFixedReward ->
// tipProportionalReward -> tipFoundationWallet chain, and the
// EIP1559/tipTRC21Fee -> tipBaseFeeBurn prerequisites. The standard fork
// sequence scan keeps Amsterdam off a schedule that never switches Osaka on.
// Both chain config renderings follow that order for every field that has a
// linear slot; tipProportionalRewardBlock, tipFoundationWalletBlock and
// tipBaseFeeBurnBlock have none, so their rendering positions are free (the
// burn switch is rendered next to TIPTRC21Fee by convention).
const (
	Frontier Fork = iota
	FrontierThawing
	Homestead
	DAO
	TIP2019
	TangerineWhistle // a.k.a. the EIP150 fork
	SpuriousDragon   // a.k.a. the EIP155 fork
	EIP158
	Byzantium
	TIPSigning
	TIPRandomize
	TIPIncreaseMasternodes
	Denylist
	TIPNoHalvingMNReward
	TIPXDCX
	TIPXDCXLending
	TIPXDCXCancellationFee
	Constantinople
	Petersburg
	Istanbul
	TIPTRC21Fee
	Berlin
	London
	Merge
	Shanghai
	Gas50x
	XDPoSV2
	TIPXDCXMiner
	TIPXDCXReceiver
	XDCxDisable
	EIP1559
	Cancun
	DynamicGasLimit
	TIPFixedReward
	TIPUpgradePenalty
	TIPEpochHalving
	TIPProportionalReward
	Prague
	Osaka
	Amsterdam
	Gas2500x
	TIPBaseFeeBurn
	TIPFoundationWallet
	TIPValidatorOrder
	TIPRandomizeDisable
	TIPSignTxRules

	// lastFork is a sentinel marking the end of the enum, not a real fork.
	// It is only used by test cases, not referenced by the production code.
	lastFork
)

// String implements fmt.Stringer.
func (f Fork) String() string {
	s, ok := forkToString[f]
	if !ok {
		return fmt.Sprintf("Unknown fork (%d)", f)
	}
	return s
}

var forkToString = map[Fork]string{
	Frontier:               "Frontier",
	FrontierThawing:        "FrontierThawing",
	Homestead:              "Homestead",
	DAO:                    "DAO",
	TIP2019:                "TIP2019",
	TangerineWhistle:       "TangerineWhistle",
	SpuriousDragon:         "SpuriousDragon",
	EIP158:                 "EIP158",
	Byzantium:              "Byzantium",
	TIPSigning:             "TIPSigning",
	TIPRandomize:           "TIPRandomize",
	TIPIncreaseMasternodes: "TIPIncreaseMasternodes",
	Denylist:               "Denylist",
	TIPNoHalvingMNReward:   "TIPNoHalvingMNReward",
	TIPXDCX:                "TIPXDCX",
	TIPXDCXLending:         "TIPXDCXLending",
	TIPXDCXCancellationFee: "TIPXDCXCancellationFee",
	Constantinople:         "Constantinople",
	Petersburg:             "Petersburg",
	Istanbul:               "Istanbul",
	TIPTRC21Fee:            "TIPTRC21Fee",
	Berlin:                 "Berlin",
	London:                 "London",
	Merge:                  "Merge",
	Shanghai:               "Shanghai",
	Gas50x:                 "Gas50x",
	XDPoSV2:                "XDPoSV2",
	TIPXDCXMiner:           "TIPXDCXMiner",
	TIPXDCXReceiver:        "TIPXDCXReceiver",
	XDCxDisable:            "XDCxDisable",
	EIP1559:                "EIP1559",
	Cancun:                 "Cancun",
	DynamicGasLimit:        "DynamicGasLimit",
	TIPFixedReward:         "TIPFixedReward",
	TIPUpgradePenalty:      "TIPUpgradePenalty",
	TIPEpochHalving:        "TIPEpochHalving",
	TIPProportionalReward:  "TIPProportionalReward",
	Prague:                 "Prague",
	Osaka:                  "Osaka",
	Amsterdam:              "Amsterdam",
	Gas2500x:               "Gas2500x",
	TIPBaseFeeBurn:         "TIPBaseFeeBurn",
	TIPFoundationWallet:    "TIPFoundationWallet",
	TIPValidatorOrder:      "TIPValidatorOrder",
	TIPRandomizeDisable:    "TIPRandomizeDisable",
	TIPSignTxRules:         "TIPSignTxRules",
}
