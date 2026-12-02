package bintrie

import (
	"github.com/XinFinOrg/XDPoSChain/common"
)

const (
	BasicDataLeafKey = 0x00
	CodeHashLeafKey  = 0x01
)

func GetBinaryTreeKey(addr common.Address, prefix []byte) []byte {
	key := make([]byte, 1+common.AddressLength+len(prefix))
	key[0] = BasicDataLeafKey
	copy(key[1:], addr[:])
	if len(prefix) > 0 {
		copy(key[1+common.AddressLength:], prefix)
	}
	return key
}

func GetCodeHashKey(addr common.Address) []byte {
	key := make([]byte, 1+common.AddressLength)
	key[0] = CodeHashLeafKey
	copy(key[1:], addr[:])
	return key
}

func StorageIndex(slot []byte) (uint64, uint64) {
	if len(slot) != 32 {
		return 0, 0
	}
	var treeIndex, subIndex uint64
	for i := 0; i < 8; i++ {
		treeIndex = (treeIndex << 8) | uint64(slot[i])
	}
	for i := 8; i < 16; i++ {
		subIndex = (subIndex << 8) | uint64(slot[i])
	}
	return treeIndex, subIndex
}

func ZeroTreeIndex() uint64 {
	return 0
}