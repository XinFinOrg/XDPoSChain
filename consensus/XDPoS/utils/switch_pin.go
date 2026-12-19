package utils

import (
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// SwitchBlockPin is the hash a chain config pins for its v2 switch block. See
// params.ChainConfig.PinnedV2SwitchBlock. The zero value pins nothing.
type SwitchBlockPin struct {
	Number uint64
	Hash   common.Hash
	Set    bool
}

// NewSwitchBlockPin reads the pin from the chain config.
func NewSwitchBlockPin(cfg *params.ChainConfig) SwitchBlockPin {
	number, hash, ok := cfg.PinnedV2SwitchBlock()
	return SwitchBlockPin{Number: number, Hash: hash, Set: ok}
}

// Check returns ErrV2SwitchBlockMismatch when header sits at the pinned
// height with another hash, and nil otherwise.
func (p SwitchBlockPin) Check(header *types.Header) error {
	if !p.Set || header == nil || header.Number == nil || !header.Number.IsUint64() || header.Number.Uint64() != p.Number {
		return nil
	}
	if hash := header.Hash(); hash != p.Hash {
		return fmt.Errorf("%w: block %d has hash %s, want %s", ErrV2SwitchBlockMismatch, p.Number, hash.Hex(), p.Hash.Hex())
	}
	return nil
}
