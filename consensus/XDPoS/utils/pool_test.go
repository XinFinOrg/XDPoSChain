package utils

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/stretchr/testify/assert"
)

func TestPoolAdd(t *testing.T) {
	assert := assert.New(t)

	pool := NewPool()
	timeout1 := types.Timeout{Round: 1, Signature: []byte{1}}
	timeout2 := types.Timeout{Round: 1, Signature: []byte{2}}
	timeout3 := types.Timeout{Round: 1, Signature: []byte{3}}
	timeout4 := types.Timeout{Round: 1, Signature: []byte{4}}
	numOfItems, pooledTimeouts, added := pool.Add(&timeout1)
	assert.True(added)
	assert.NotNil(pooledTimeouts)
	assert.Equal(1, numOfItems)
	numOfItems, pooledTimeouts, added = pool.Add(&timeout1)
	assert.True(added)
	assert.NotNil(pooledTimeouts)
	// Duplicates should not be added
	assert.Equal(1, numOfItems)

	// Should add the one that is not a duplicates
	numOfItems, pooledTimeouts, added = pool.Add(&timeout2)

	assert.True(added)
	assert.NotNil(pooledTimeouts)
	assert.Equal(2, numOfItems)

	// Try to add one more to the same round, it should also trigger threshold
	numOfItems, pooledTimeouts, added = pool.Add(&timeout3)
	assert.True(added)
	assert.NotNil(pooledTimeouts)
	assert.Equal(3, numOfItems)

	// Only after manually clearned the pool at its objKey, we shall not have any value for this particular key
	pool.ClearPoolKeyByObj(&timeout3)
	numOfItems, pooledTimeouts, added = pool.Add(&timeout4)

	assert.True(added)
	assert.NotNil(pooledTimeouts)
	assert.Equal(1, numOfItems)

	pool = NewPool()
	numOfItems, pooledTimeouts, added = pool.Add(&timeout1)
	assert.True(added)
	assert.NotNil(pooledTimeouts)
	assert.Equal(1, numOfItems)

	numOfItems, pooledTimeouts, added = pool.Add(&timeout2)

	assert.Equal(2, numOfItems)
	assert.True(added)
	assert.NotNil(pooledTimeouts)
	pool.Clear()

	// Pool has been cleared. Start from 0 again
	numOfItems, pooledTimeouts, added = pool.Add(&timeout3)
	assert.Equal(1, numOfItems)
	assert.True(added)
	assert.NotNil(pooledTimeouts)
}

func TestPoolAddKeepsOneVotePerSigner(t *testing.T) {
	assert := assert.New(t)
	pool := NewPool()

	block := &types.BlockInfo{Hash: common.HexToHash("0x01"), Round: 1, Number: big.NewInt(10)}
	otherBlock := &types.BlockInfo{Hash: common.HexToHash("0x02"), Round: 1, Number: big.NewInt(11)}
	signer := common.Address{1}
	otherSigner := common.Address{2}

	first := &types.Vote{ProposedBlockInfo: block, Signature: []byte{1}, GapNumber: 450}
	first.SetSigner(signer)
	variant := &types.Vote{ProposedBlockInfo: block, Signature: []byte{2}, GapNumber: 450}
	variant.SetSigner(signer)
	secondSigner := &types.Vote{ProposedBlockInfo: block, Signature: []byte{3}, GapNumber: 450}
	secondSigner.SetSigner(otherSigner)
	otherBlockVote := &types.Vote{ProposedBlockInfo: otherBlock, Signature: []byte{4}, GapNumber: 450}
	otherBlockVote.SetSigner(signer)

	num, pooled, added := pool.Add(first)
	assert.True(added)
	assert.Equal(1, num)
	assert.Len(pooled, 1)

	num, pooled, added = pool.Add(variant)
	assert.False(added)
	assert.Nil(pooled)
	assert.Equal(1, num)
	assert.Equal(1, pool.Size(first.PoolKey()))

	num, _, added = pool.Add(secondSigner)
	assert.True(added)
	assert.Equal(2, num)

	// Same round, another block: equivocation, and the hash is free for the
	// signer to pick, so it must not open a new slot.
	num, pooled, added = pool.Add(otherBlockVote)
	assert.False(added)
	assert.Nil(pooled)
	assert.Equal(0, num)
	assert.Equal(0, pool.Size(otherBlockVote.PoolKey()))
	assert.Equal(2, pool.Size(first.PoolKey()))

	// The next round is a new scope.
	nextRound := &types.Vote{ProposedBlockInfo: &types.BlockInfo{Hash: common.HexToHash("0x03"), Round: 2, Number: big.NewInt(11)}, Signature: []byte{5}, GapNumber: 450}
	nextRound.SetSigner(signer)
	_, _, added = pool.Add(nextRound)
	assert.True(added)
}

func TestPoolAddSameMessageIsIdempotent(t *testing.T) {
	assert := assert.New(t)
	pool := NewPool()
	timeout := &types.Timeout{Round: 1, Signature: []byte{1}, GapNumber: 450}
	timeout.SetSigner(common.Address{1})

	_, _, added := pool.Add(timeout)
	assert.True(added)
	// A resend of the same signed message, as the countdown does every period.
	resend := &types.Timeout{Round: 1, Signature: []byte{1}, GapNumber: 450}
	resend.SetSigner(common.Address{1})
	num, pooled, added := pool.Add(resend)
	assert.True(added)
	assert.Equal(1, num)
	assert.Len(pooled, 1)

	variant := &types.Timeout{Round: 1, Signature: []byte{2}, GapNumber: 450}
	variant.SetSigner(common.Address{1})
	_, _, added = pool.Add(variant)
	assert.False(added)

	// Another gap number is another key for timeouts.
	otherGap := &types.Timeout{Round: 1, Signature: []byte{3}, GapNumber: 1350}
	otherGap.SetSigner(common.Address{1})
	_, _, added = pool.Add(otherGap)
	assert.True(added)
}

func TestPoolClearReleasesSigner(t *testing.T) {
	assert := assert.New(t)
	pool := NewPool()
	signer := common.Address{1}
	a := &types.Vote{ProposedBlockInfo: &types.BlockInfo{Hash: common.HexToHash("0x01"), Round: 1, Number: big.NewInt(10)}, Signature: []byte{1}, GapNumber: 450}
	a.SetSigner(signer)
	b := &types.Vote{ProposedBlockInfo: &types.BlockInfo{Hash: common.HexToHash("0x02"), Round: 1, Number: big.NewInt(10)}, Signature: []byte{2}, GapNumber: 450}
	b.SetSigner(signer)

	_, _, added := pool.Add(a)
	assert.True(added)
	pool.ClearByPoolKey(a.PoolKey())
	_, _, added = pool.Add(b)
	assert.True(added)
	assert.Len(pool.signers, 1)

	pool.ClearPoolKeyByObj(b)
	assert.Len(pool.signers, 0)
	_, _, added = pool.Add(a)
	assert.True(added)
	pool.Clear()
	assert.Len(pool.signers, 0)
}
