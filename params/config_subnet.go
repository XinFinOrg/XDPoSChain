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

package params

import (
	"errors"
	"fmt"
	"math/big"
)

// ErrInvalidSubnetConfig reports a subnet chain config the subnet consensus
// rules cannot run on.
var ErrInvalidSubnetConfig = errors.New("invalid XDPoS subnet config")

// IsSubnet reports whether the chain runs the XDC subnet consensus rules.
func (c *ChainConfig) IsSubnet() bool {
	return c != nil && c.XDPoS != nil && c.XDPoS.IsSubnet
}

// checkSubnetConfig enforces the shape the unified subnet rules assume. It is
// a no-op for chains that do not set XDPoS.IsSubnet.
//
//   - The v2 engine runs from genesis: V2.SwitchBlock and V2.SwitchEpoch are 0,
//     since subnet epochs are numbered by block (epoch = number / Epoch).
//   - 1 <= Gap <= Epoch - 2, so the first gap block (Epoch - Gap) is at least
//     block 2 and at least one mined block (block 1) precedes the first
//     gap-block penalty walk. This does not make a schedule safe for a given
//     validator set: the walk counts mined blocks in segments of Epoch - Gap
//     and Gap blocks (Epoch - Gap - 1 in the first epoch) and penalizes a
//     masternode that mined none in one, so each segment needs at least as many
//     blocks as there are active masternodes. MaxMasternodes is only a cap on
//     that count, so it cannot be checked here.
//   - Modern EVM forks (EIP-1559, TIPBaseFeeBurn, Cancun, Prague, Osaka,
//     Amsterdam) are permitted and validated by checkConfigForkOrder, because
//     unified subnets use the standard XDPoS mainnet header RLP/JSON layout.
//   - TIPSigning is active from genesis (TIPSigningBlock is 0), as on legacy
//     subnets: every signing transaction counts, whatever its receipt, so the
//     penalty and reward hooks never depend on receipts or on which entry the
//     signing-tx cache holds.
//   - TIPValidatorOrder is active from genesis (TIPValidatorOrderBlock is 0), so
//     full verification and the fast-sync pivot check both compare an epoch
//     switch's validators in order, and the header cannot choose the leaders.
//   - The masternode reward is the flat legacy one: no halving
//     (TIPNoHalvingMNRewardBlock is 0) and none of the tiered reward forks.
//   - Every v2 config caps the masternodes (maxMasternodes > 0), which the
//     subnet applies to its candidates at each epoch switch.
func (c *ChainConfig) checkSubnetConfig() error {
	if !c.IsSubnet() {
		return nil
	}
	x := c.XDPoS
	if x.V2 == nil || x.V2.SwitchBlock == nil || x.V2.SwitchBlock.Sign() != 0 {
		return fmt.Errorf("%w: XDPoS.V2.SwitchBlock must be 0, the subnet runs the v2 engine from genesis", ErrInvalidSubnetConfig)
	}
	if x.V2.SwitchEpoch != 0 {
		return fmt.Errorf("%w: XDPoS.V2.SwitchEpoch must be 0, subnet epochs are numbered by block", ErrInvalidSubnetConfig)
	}
	if x.Gap < 1 {
		return fmt.Errorf("%w: XDPoS.Gap %d must be at least 1", ErrInvalidSubnetConfig, x.Gap)
	}
	if x.Epoch <= x.Gap+1 {
		return fmt.Errorf("%w: XDPoS.Epoch (%d) - XDPoS.Gap (%d) must be at least 2, so the first gap block has at least one mined block before it", ErrInvalidSubnetConfig, x.Epoch, x.Gap)
	}
	if c.TIPSigningBlock == nil || c.TIPSigningBlock.Sign() != 0 {
		return fmt.Errorf("%w: TIPSigningBlock must be 0, the subnet counts every signing transaction from genesis", ErrInvalidSubnetConfig)
	}
	if c.TIPValidatorOrderBlock == nil || c.TIPValidatorOrderBlock.Sign() != 0 {
		return fmt.Errorf("%w: TIPValidatorOrderBlock must be 0, the subnet checks the epoch-switch validator order from genesis", ErrInvalidSubnetConfig)
	}
	if c.TIPNoHalvingMNRewardBlock == nil || c.TIPNoHalvingMNRewardBlock.Sign() != 0 {
		return fmt.Errorf("%w: TIPNoHalvingMNRewardBlock must be 0, the subnet reward does not halve", ErrInvalidSubnetConfig)
	}
	for _, fork := range []struct {
		name  string
		block *big.Int
	}{
		{"TIPFixedRewardBlock", c.TIPFixedRewardBlock},
		{"TIPProportionalRewardBlock", c.TIPProportionalRewardBlock},
		{"TIPEpochHalvingBlock", c.TIPEpochHalvingBlock},
	} {
		if fork.block != nil {
			return fmt.Errorf("%w: %s must be unset, the subnet pays the flat masternode reward", ErrInvalidSubnetConfig, fork.name)
		}
	}
	for round, cfg := range x.V2.AllConfigs {
		if cfg != nil && cfg.MaxMasternodes <= 0 {
			return fmt.Errorf("%w: XDPoS.V2.AllConfigs[%d].MaxMasternodes must be positive", ErrInvalidSubnetConfig, round)
		}
	}
	return nil
}
