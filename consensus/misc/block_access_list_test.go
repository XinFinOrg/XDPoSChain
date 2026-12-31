package misc

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func TestVerifyBlockAccessListHash(t *testing.T) {
	hash := types.EmptyBlockAccessListHash
	for _, tc := range []struct {
		name      string
		amsterdam *big.Int
		number    *big.Int
		hasHash   bool
		wantErr   bool
	}{
		{name: "pre-amsterdam nil", amsterdam: big.NewInt(10), number: big.NewInt(9), hasHash: false, wantErr: false},
		{name: "pre-amsterdam set", amsterdam: big.NewInt(10), number: big.NewInt(9), hasHash: true, wantErr: true},
		{name: "amsterdam set", amsterdam: big.NewInt(10), number: big.NewInt(10), hasHash: true, wantErr: false},
		{name: "amsterdam nil", amsterdam: big.NewInt(10), number: big.NewInt(10), hasHash: false, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &params.ChainConfig{AmsterdamBlock: tc.amsterdam}
			header := &types.Header{Number: tc.number}
			if tc.hasHash {
				v := hash
				header.BlockAccessListHash = &v
			}
			err := VerifyBlockAccessListHash(config, header)
			if (err != nil) != tc.wantErr {
				t.Fatalf("VerifyBlockAccessListHash() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
