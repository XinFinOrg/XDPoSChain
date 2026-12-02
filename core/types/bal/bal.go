package bal

import (
	"github.com/XinFinOrg/XDPoSChain/common"
)

type ConstructionBlockAccessList struct {
	addresses map[common.Address]bool
	slots     map[common.Address]map[common.Hash]bool
}

func NewConstructionBlockAccessList() *ConstructionBlockAccessList {
	return &ConstructionBlockAccessList{
		addresses: make(map[common.Address]bool),
		slots:     make(map[common.Address]map[common.Hash]bool),
	}
}

func (b *ConstructionBlockAccessList) AddAddress(addr common.Address) {
	if b != nil {
		b.addresses[addr] = true
	}
}

func (b *ConstructionBlockAccessList) AddSlot(addr common.Address, slot common.Hash) {
	if b != nil {
		if b.slots[addr] == nil {
			b.slots[addr] = make(map[common.Hash]bool)
		}
		b.slots[addr][slot] = true
	}
}

func (b *ConstructionBlockAccessList) Merge(other *ConstructionBlockAccessList) {
	if b == nil || other == nil {
		return
	}
	for addr := range other.addresses {
		b.addresses[addr] = true
	}
	for addr, slots := range other.slots {
		if b.slots[addr] == nil {
			b.slots[addr] = make(map[common.Hash]bool)
		}
		for slot := range slots {
			b.slots[addr][slot] = true
		}
	}
}

func (b *ConstructionBlockAccessList) Finalise() *ConstructionBlockAccessList {
	return b
}

func (b *ConstructionBlockAccessList) Hash() common.Hash {
	if b == nil {
		return common.Hash{}
	}
	return common.Hash{}
}

func (b *ConstructionBlockAccessList) Addresses() []common.Address {
	if b == nil {
		return nil
	}
	addrs := make([]common.Address, 0, len(b.addresses))
	for addr := range b.addresses {
		addrs = append(addrs, addr)
	}
	return addrs
}

func (b *ConstructionBlockAccessList) Slots(addr common.Address) []common.Hash {
	if b == nil || b.slots[addr] == nil {
		return nil
	}
	slots := make([]common.Hash, 0, len(b.slots[addr]))
	for slot := range b.slots[addr] {
		slots = append(slots, slot)
	}
	return slots
}