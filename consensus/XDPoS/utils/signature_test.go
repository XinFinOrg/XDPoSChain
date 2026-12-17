package utils

import (
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/stretchr/testify/assert"
)

// TestCheckSignatureFormat checks that a signature no backend recovers a key
// from is refused, whichever backend this test is built with, and that a
// well-formed one, high S included, passes.
func TestCheckSignatureFormat(t *testing.T) {
	k, _ := crypto.GenerateKey()
	sig, err := crypto.Sign(crypto.Keccak256([]byte("msg")), k)
	assert.NoError(t, err)
	assert.NoError(t, CheckSignatureFormat(sig))

	with := func(edit func(s []byte)) []byte {
		s := append([]byte(nil), sig...)
		edit(s)
		return s
	}
	n := secp256k1N.FillBytes(make([]byte, 32))
	highS := new(big.Int).Sub(secp256k1N, new(big.Int).SetBytes(sig[32:64])).FillBytes(make([]byte, 32))
	assert.NoError(t, CheckSignatureFormat(with(func(s []byte) { copy(s[32:64], highS) })), "high S is a separate check")

	for name, bad := range map[string][]byte{
		"short":           sig[:64],
		"long":            append(append([]byte(nil), sig...), 0),
		"recovery id 4":   with(func(s []byte) { s[64] += 4 }), // the pure-Go backend accepts 4..7
		"recovery id 255": with(func(s []byte) { s[64] = 255 }),
		"r zero":          with(func(s []byte) { clear(s[:32]) }),
		"s zero":          with(func(s []byte) { clear(s[32:64]) }),
		"r = N":           with(func(s []byte) { copy(s[:32], n) }),
		"s = N":           with(func(s []byte) { copy(s[32:64], n) }),
	} {
		assert.ErrorIs(t, CheckSignatureFormat(bad), ErrUnrecoverableSignature, name)
	}
}

// TestSigFaultLog checks that failures a peer causes with its signatures log
// at Debug, wrapped or not, and that this node's own failures keep the
// caller's level.
func TestSigFaultLog(t *testing.T) {
	ptr := func(f func(string, ...interface{})) uintptr { return reflect.ValueOf(f).Pointer() }
	for _, err := range []error{
		ErrUnrecoverableSignature,
		ErrInvalidSignature,
		fmt.Errorf("fail to verify TC due to signature mis-match: %w", ErrSignerNotMasternode),
	} {
		assert.Equal(t, ptr(log.Debug), ptr(SigFaultLog(err, log.Warn)), err.Error())
	}
	assert.Equal(t, ptr(log.Error), ptr(SigFaultLog(errors.New("snapshot not found"), log.Error)))
}
