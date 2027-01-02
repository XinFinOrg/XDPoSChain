package utils

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
)

var secp256k1N = crypto.S256().Params().N

// maxRecoveryID is the largest recovery id any crypto.Ecrecover backend
// accepts: the pure-Go one passes v+27 to RecoverCompact, which takes 27 to 34.
const maxRecoveryID = 7

// CheckSignatureFormat reports, wrapped in ErrUnrecoverableSignature, a
// signature that every build of every version rejects: one that is not 65
// bytes, has a recovery id above 7, or has r or s outside [1, N). Only these
// may cost a peer its connection, since no node relays one.
//
// Recovery ids 4 to 7 pass: the cgo backend refuses them, but the pure-Go one
// recovers the key of v & 3, so a pure-Go node verifies and relays such a
// signature honestly. They are left to crypto.Ecrecover: a cgo node rejects
// them as ErrInvalidSignature, without a disconnect, and a pure-Go node
// accepts them. A high s is in range too: the low-S rule is a separate check.
func CheckSignatureFormat(sig []byte) error {
	if len(sig) != crypto.SignatureLength {
		return fmt.Errorf("%w: length %d", ErrUnrecoverableSignature, len(sig))
	}
	if v := sig[crypto.RecoveryIDOffset]; v > maxRecoveryID {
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
// peer-supplied signatures caused it (malformed, unrecoverable, high S, not a
// masternode, or below the certificate threshold), since any peer can produce
// those with every message it sends, and fallback for this node's own failures,
// such as a missing snapshot.
func SigFaultLog(err error, fallback func(msg string, ctx ...interface{})) func(msg string, ctx ...interface{}) {
	if errors.Is(err, ErrUnrecoverableSignature) ||
		errors.Is(err, ErrInvalidSignature) ||
		errors.Is(err, ErrSignerNotMasternode) ||
		errors.Is(err, ErrInvalidQCSignatures) ||
		errors.Is(err, ErrInvalidTCSignatures) {
		return log.Debug
	}
	return fallback
}
