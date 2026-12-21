package types

import (
	"container/heap"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
)

func TestLendingTxByNoncePopClearsSlot(t *testing.T) {
	heads := make(LendingTxByNonce, 0, 3)
	for _, nonce := range []uint64{2, 0, 1} {
		heads = append(heads, NewLendingTransaction(nonce, big.NewInt(1), 1, 30,
			common.Address{}, common.Address{}, common.Address{}, common.Address{},
			false, "NEW", "BID", "LO", common.Hash{}, nonce, nonce, ""))
	}
	heap.Init(&heads)
	for i := 0; i < 3; i++ {
		heap.Pop(&heads)
		if slot := heads[:cap(heads)][len(heads)]; slot != nil {
			t.Fatalf("pop %d left %v in the backing array", i, slot)
		}
	}
}
