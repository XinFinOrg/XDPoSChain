package misc

import (
	"errors"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// VerifyBlockAccessListHash requires the block access list hash exactly from
// the Amsterdam fork on.
func VerifyBlockAccessListHash(config *params.ChainConfig, header *types.Header) error {
	if config.IsAmsterdam(header.Number) {
		if header.BlockAccessListHash == nil {
			return errors.New("block access list hash not set in header")
		}
	} else if header.BlockAccessListHash != nil {
		return errors.New("block had access list before Amsterdam")
	}
	return nil
}
