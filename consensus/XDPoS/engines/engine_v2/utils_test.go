package engine_v2

import (
	"crypto/ecdsa"
	"math/big"
	"sort"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/stretchr/testify/assert"
)

func addrOf(k *ecdsa.PrivateKey) common.Address {
	return crypto.PubkeyToAddress(k.PublicKey)
}

func signMsg(t *testing.T, k *ecdsa.PrivateKey, h common.Hash) types.Signature {
	t.Helper()
	sig, err := crypto.Sign(h.Bytes(), k)
	if err != nil {
		t.Fatalf("crypto.Sign: %v", err)
	}
	return sig
}

// flipSignature returns the malleable counterpart of sig: same r, s' = N - s, v' = v ^ 1.
// The result recovers the same public key as the input but is byte-distinct and
// has S in the upper half of the curve order.
func flipSignature(sig types.Signature) types.Signature {
	flipped := make(types.Signature, 65)
	copy(flipped, sig)
	s := new(big.Int).SetBytes(sig[32:64])
	sFlipped := new(big.Int).Sub(crypto.S256().Params().N, s)
	sFlipped.FillBytes(flipped[32:64])
	flipped[64] = sig[64] ^ 1
	return flipped
}

// pooledVote returns a vote as the pool holds it after admission: signed over
// msg by k, with its signer recovered.
func pooledVote(t *testing.T, k *ecdsa.PrivateKey, msg common.Hash) *types.Vote {
	t.Helper()
	v := &types.Vote{Signature: signMsg(t, k, msg)}
	v.SetSigner(addrOf(k))
	return v
}

func sortedAddrs(keys ...*ecdsa.PrivateKey) []common.Address {
	addrs := make([]common.Address, len(keys))
	for i, k := range keys {
		addrs[i] = addrOf(k)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Cmp(addrs[j]) < 0 })
	return addrs
}

func TestPooledSignatures_OnePerMasternode(t *testing.T) {
	msg := common.HexToHash("0xdeadbeef")
	k1, _ := crypto.GenerateKey()
	k2, _ := crypto.GenerateKey()
	k3, _ := crypto.GenerateKey()
	pooled := map[common.Hash]utils.PoolObj{
		common.HexToHash("0x1"): pooledVote(t, k1, msg),
		common.HexToHash("0x2"): pooledVote(t, k2, msg),
		common.HexToHash("0x3"): pooledVote(t, k3, msg),
	}

	sigs, signers, dups := pooledSignatures(pooled, []common.Address{addrOf(k1), addrOf(k2), addrOf(k3)})
	assert.Empty(t, dups)
	assert.Equal(t, sortedAddrs(k1, k2, k3), signers, "signers ordered by address")
	assert.Len(t, sigs, 3)
	for i, signer := range signers {
		for _, obj := range pooled {
			if obj.GetSigner() == signer {
				assert.Equal(t, obj.(*types.Vote).Signature, sigs[i], "signatures parallel to signers")
			}
		}
	}
}

func TestPooledSignatures_EmptyInput(t *testing.T) {
	sigs, signers, dups := pooledSignatures(nil, []common.Address{common.HexToAddress("0x1")})
	assert.Empty(t, sigs)
	assert.Empty(t, signers)
	assert.Empty(t, dups)
}

func TestPooledSignatures_NonMasternodeAndUnsignedSkipped(t *testing.T) {
	msg := common.HexToHash("0xfeed")
	k1, _ := crypto.GenerateKey()
	kStranger, _ := crypto.GenerateKey() // a candidate, not a masternode
	kUnsigned, _ := crypto.GenerateKey()
	unsigned := &types.Vote{Signature: signMsg(t, kUnsigned, msg)} // signer never recovered
	pooled := map[common.Hash]utils.PoolObj{
		common.HexToHash("0x1"): pooledVote(t, k1, msg),
		common.HexToHash("0x2"): pooledVote(t, kStranger, msg),
		common.HexToHash("0x3"): unsigned,
	}

	sigs, signers, dups := pooledSignatures(pooled, []common.Address{addrOf(k1), addrOf(kUnsigned)})
	assert.Empty(t, dups)
	assert.Equal(t, []common.Address{addrOf(k1)}, signers)
	assert.Len(t, sigs, 1)
}

func TestPooledSignatures_DuplicateSignerKeptOnceReportedOnce(t *testing.T) {
	msg := common.HexToHash("0xbeef")
	k1, _ := crypto.GenerateKey()
	k2, _ := crypto.GenerateKey()
	// k1 four times and k2 three times under different pool hashes.
	pooled := map[common.Hash]utils.PoolObj{}
	for i := 0; i < 4; i++ {
		pooled[common.BigToHash(big.NewInt(int64(10+i)))] = pooledVote(t, k1, msg)
	}
	for i := 0; i < 3; i++ {
		pooled[common.BigToHash(big.NewInt(int64(20+i)))] = pooledVote(t, k2, msg)
	}

	sigs, signers, dups := pooledSignatures(pooled, []common.Address{addrOf(k1), addrOf(k2)})
	assert.Equal(t, sortedAddrs(k1, k2), signers)
	assert.Len(t, sigs, 2)
	assert.Equal(t, sortedAddrs(k1, k2), dups, "each duplicated signer listed once")
}

func TestPooledSignatures_EmptyMasternodesKeepsNothing(t *testing.T) {
	msg := common.HexToHash("0xfade")
	k1, _ := crypto.GenerateKey()
	pooled := map[common.Hash]utils.PoolObj{common.HexToHash("0x1"): pooledVote(t, k1, msg)}

	sigs, signers, dups := pooledSignatures(pooled, nil)
	assert.Empty(t, sigs)
	assert.Empty(t, signers)
	assert.Empty(t, dups)
}

// TestPooledSignatures_DoesNotRecoverSignatures pins down that the pool is not
// verified again when a certificate is built: the signer recovered at
// admission is used as is. A signature that would not recover is still taken,
// which is why only admitted messages may carry a signer.
func TestPooledSignatures_DoesNotRecoverSignatures(t *testing.T) {
	k1, _ := crypto.GenerateKey()
	garbage := make(types.Signature, 65) // ecrecover fails on it
	v := &types.Vote{Signature: garbage}
	v.SetSigner(addrOf(k1))

	sigs, signers, _ := pooledSignatures(map[common.Hash]utils.PoolObj{common.HexToHash("0x1"): v}, []common.Address{addrOf(k1)})
	assert.Equal(t, []common.Address{addrOf(k1)}, signers)
	assert.Equal(t, []types.Signature{garbage}, sigs)
}

func TestPooledSignatures_Timeouts(t *testing.T) {
	msg := common.HexToHash("0xface")
	k1, _ := crypto.GenerateKey()
	k2, _ := crypto.GenerateKey()
	timeout := func(k *ecdsa.PrivateKey) *types.Timeout {
		to := &types.Timeout{Signature: signMsg(t, k, msg)}
		to.SetSigner(addrOf(k))
		return to
	}
	pooled := map[common.Hash]utils.PoolObj{
		common.HexToHash("0x1"): timeout(k1),
		common.HexToHash("0x2"): timeout(k2),
		common.HexToHash("0x3"): timeout(k1),
	}

	sigs, signers, dups := pooledSignatures(pooled, []common.Address{addrOf(k1), addrOf(k2)})
	assert.Equal(t, sortedAddrs(k1, k2), signers)
	assert.Len(t, sigs, 2)
	assert.Equal(t, []common.Address{addrOf(k1)}, dups)
}

func TestHasLowS_AcceptsCanonicalSignature(t *testing.T) {
	k, _ := crypto.GenerateKey()
	sig := signMsg(t, k, common.HexToHash("0xab"))
	assert.True(t, hasLowS(sig), "crypto.Sign produces canonical low-S; should be accepted")
}

func TestHasLowS_RejectsMalleableCounterpart(t *testing.T) {
	k, _ := crypto.GenerateKey()
	sig := signMsg(t, k, common.HexToHash("0xab"))
	flipped := flipSignature(sig)
	assert.NotEqual(t, sig, flipped, "flipSignature must produce byte-distinct signature")
	assert.True(t, hasLowS(sig))
	assert.False(t, hasLowS(flipped), "high-S counterpart must be rejected")
}

func TestHasLowS_RejectsWrongLength(t *testing.T) {
	for _, n := range []int{0, 1, 32, 64, 66, 128} {
		assert.Falsef(t, hasLowS(make(types.Signature, n)), "length %d must be rejected", n)
	}
}

func TestHasLowS_BoundaryAtHalfN(t *testing.T) {
	// s == halfN: low-S is `s <= floor(N/2)`, so the midpoint must be accepted.
	atHalf := make(types.Signature, 65)
	secp256k1halfN.FillBytes(atHalf[32:64])
	assert.True(t, hasLowS(atHalf), "s == halfN must be accepted")

	// s == halfN + 1: just over the boundary, must be rejected.
	overHalf := make(types.Signature, 65)
	new(big.Int).Add(secp256k1halfN, big.NewInt(1)).FillBytes(overHalf[32:64])
	assert.False(t, hasLowS(overHalf), "s == halfN+1 must be rejected")

	// s == 1: minimum valid s, must be accepted.
	minS := make(types.Signature, 65)
	big.NewInt(1).FillBytes(minS[32:64])
	assert.True(t, hasLowS(minS))
}

func TestVerifyMsgSignature_RejectsMalleableSignature(t *testing.T) {
	x := &XDPoS_v2{}
	msg := common.HexToHash("0xabc1")
	k, _ := crypto.GenerateKey()
	flipped := flipSignature(signMsg(t, k, msg))

	verified, signer, err := x.verifyMsgSignature(msg, flipped, []common.Address{addrOf(k)})
	assert.False(t, verified)
	assert.Equal(t, addrOf(k), signer, "signer is recovered so the attack can be attributed in logs")
	assert.ErrorIs(t, err, utils.ErrInvalidSignature)
}

func TestRecoverUniqueSigners_RejectsBatchOnMalleableSignature(t *testing.T) {
	msg := common.HexToHash("0xabc2")
	k1, _ := crypto.GenerateKey()
	k2, _ := crypto.GenerateKey()
	good := signMsg(t, k1, msg)
	bad := flipSignature(signMsg(t, k2, msg))

	// Strict-by-design: one malleable signature fails the entire batch so that
	// peer-supplied TC/QC certs containing any malleable sig are rejected whole.
	unique, dups, err := RecoverUniqueSigners(msg, []types.Signature{good, bad})
	assert.ErrorIs(t, err, utils.ErrInvalidSignature)
	assert.Nil(t, unique)
	assert.Nil(t, dups)
}
