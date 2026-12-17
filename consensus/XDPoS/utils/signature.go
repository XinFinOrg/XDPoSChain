package utils

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
)

var secp256k1N = crypto.S256().Params().N

// CheckSignatureFormat reports, wrapped in ErrUnrecoverableSignature, a
// signature outside the canonical format: one that is not 65 bytes, has a
// recovery id of 4 or more, or has r or s outside [1, N). It runs before
// crypto.Ecrecover so that every build rejects the same signatures: the cgo
// backend refuses recovery ids 4 to 7, but the pure-Go one accepts them and
// recovers the key of v & 3. A high s is in range: the low-S rule is a
// separate check.
func CheckSignatureFormat(sig []byte) error {
	if len(sig) != crypto.SignatureLength {
		return fmt.Errorf("%w: length %d", ErrUnrecoverableSignature, len(sig))
	}
	if v := sig[crypto.RecoveryIDOffset]; v >= 4 {
		return fmt.Errorf("%w: recovery id %d", ErrUnrecoverableSignature, v)
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	if r.Sign() == 0 || r.Cmp(secp256k1N) >= 0 || s.Sign() == 0 || s.Cmp(secp256k1N) >= 0 {
		return fmt.Errorf("%w: r or s out of range", ErrUnrecoverableSignature)
	}
	return nil
}

// SigFaultLog picks the level for a signature verification error: Debug when
// a signature the peer chose caused it (malformed, unrecoverable, high S, or
// not a masternode), since any peer can produce those with every message it
// sends, and fallback for this node's own failures, such as a missing
// snapshot.
func SigFaultLog(err error, fallback func(msg string, ctx ...interface{})) func(msg string, ctx ...interface{}) {
	if errors.Is(err, ErrUnrecoverableSignature) ||
		errors.Is(err, ErrInvalidSignature) ||
		errors.Is(err, ErrSignerNotMasternode) {
		return log.Debug
	}
	return fallback
}
