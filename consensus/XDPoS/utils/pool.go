package utils

import (
	"sync"

	"github.com/XinFinOrg/XDPoSChain/common"
)

type PoolObj interface {
	Hash() common.Hash
	PoolKey() string
	GetSigner() common.Address
	DeepCopy() interface{}
}

// SignerScoped limits a signer to one entry across pool keys. Otherwise the scope is the pool key.
type SignerScoped interface {
	SignerScope() string
}

// Note: must use `NewPool()` to create `Pool` since field `objList` is a map
type Pool struct {
	objList map[string]map[common.Hash]PoolObj
	// signers maps a signer scope to the pool key holding each signer's entry.
	signers map[string]map[common.Address]string
	lock    sync.RWMutex // Protects the pool fields
}

func NewPool() *Pool {
	return &Pool{
		objList: make(map[string]map[common.Hash]PoolObj),
		signers: make(map[string]map[common.Address]string),
	}
}

func signerScope(obj PoolObj) string {
	if s, ok := obj.(SignerScoped); ok {
		return s.SignerScope()
	}
	return obj.PoolKey()
}

func (p *Pool) Get() map[string]map[common.Hash]PoolObj {
	p.lock.RLock()
	defer p.lock.RUnlock()
	dataCopy := make(map[string]map[common.Hash]PoolObj, len(p.objList))
	for k1, v1 := range p.objList {
		dataCopy[k1] = make(map[common.Hash]PoolObj, len(v1))
		for k2, v2 := range v1 {
			dataCopy[k1][k2] = v2.DeepCopy().(PoolObj)
		}
	}

	return dataCopy
}

// Add stores obj by hash under its pool key. The same hash reports added without a second copy.
// A non-zero signer may hold one different message per scope; a zero signer is not indexed.
func (p *Pool) Add(obj PoolObj) (int, map[common.Hash]PoolObj, bool) {
	p.lock.Lock()
	defer p.lock.Unlock()
	poolKey := obj.PoolKey()
	hash := obj.Hash()
	objListKeyed := p.objList[poolKey]
	if _, known := objListKeyed[hash]; !known {
		if signer := obj.GetSigner(); signer != (common.Address{}) {
			scope := signerScope(obj)
			if _, taken := p.signers[scope][signer]; taken {
				return len(objListKeyed), nil, false
			}
			if p.signers[scope] == nil {
				p.signers[scope] = make(map[common.Address]string)
			}
			p.signers[scope][signer] = poolKey
		}
		if objListKeyed == nil {
			objListKeyed = make(map[common.Hash]PoolObj)
			p.objList[poolKey] = objListKeyed
		}
		objListKeyed[hash] = obj
	}
	numOfItems := len(objListKeyed)

	dataCopy := make(map[common.Hash]PoolObj, len(objListKeyed))
	for k, v := range objListKeyed {
		dataCopy[k] = v.DeepCopy().(PoolObj)
	}

	return numOfItems, dataCopy, true
}

func (p *Pool) Size(poolKey string) int {
	p.lock.RLock()
	defer p.lock.RUnlock()

	objListKeyed, ok := p.objList[poolKey]
	if !ok {
		return 0
	}
	return len(objListKeyed)
}

func (p *Pool) PoolObjKeysList() []string {
	p.lock.RLock()
	defer p.lock.RUnlock()

	keyList := make([]string, 0, len(p.objList))
	for key := range p.objList {
		keyList = append(keyList, key)
	}
	return keyList
}

// deleteKeyLocked removes poolKey and releases its signers' scope entries.
// The caller holds p.lock.
func (p *Pool) deleteKeyLocked(poolKey string) {
	for _, obj := range p.objList[poolKey] {
		signer := obj.GetSigner()
		if signer == (common.Address{}) {
			continue
		}
		scope := signerScope(obj)
		if p.signers[scope][signer] == poolKey {
			delete(p.signers[scope], signer)
			if len(p.signers[scope]) == 0 {
				delete(p.signers, scope)
			}
		}
	}
	delete(p.objList, poolKey)
}

// Given the pool object, clear all object under the same pool key
func (p *Pool) ClearPoolKeyByObj(obj PoolObj) {
	p.lock.Lock()
	defer p.lock.Unlock()

	p.deleteKeyLocked(obj.PoolKey())
}

// Given the pool key, clean its content
func (p *Pool) ClearByPoolKey(poolKey string) {
	p.lock.Lock()
	defer p.lock.Unlock()

	p.deleteKeyLocked(poolKey)
}

func (p *Pool) Clear() {
	p.lock.Lock()
	defer p.lock.Unlock()

	p.objList = make(map[string]map[common.Hash]PoolObj)
	p.signers = make(map[string]map[common.Address]string)
}

func (p *Pool) GetObjsByKey(poolKey string) []PoolObj {
	p.lock.RLock()
	defer p.lock.RUnlock()

	objListKeyed, ok := p.objList[poolKey]
	if !ok {
		return []PoolObj{}
	}
	objList := make([]PoolObj, len(objListKeyed))
	cnt := 0
	for _, obj := range objListKeyed {
		objList[cnt] = obj.DeepCopy().(PoolObj)
		cnt++
	}
	return objList
}
