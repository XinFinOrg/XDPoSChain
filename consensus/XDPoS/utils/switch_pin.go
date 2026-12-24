package utils

import (
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// CheckSwitchBlockPin refuses a header at the pinned height with another hash.
// A nil pin refuses nothing.
func CheckSwitchBlockPin(pin *params.V2SwitchBlockPin, header *types.Header) error {
	if pin == nil || header == nil || header.Number == nil || !header.Number.IsUint64() || header.Number.Uint64() != pin.Number {
		return nil
	}
	if hash := header.Hash(); hash != pin.Hash {
		return fmt.Errorf("%w: block %d has hash %s, want %s", ErrV2SwitchBlockMismatch, pin.Number, hash.Hex(), pin.Hash.Hex())
	}
	return nil
}
