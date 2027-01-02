// Copyright 2014 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package types

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/holiman/uint256"
)

var (
	ErrInvalidSig           = errors.New("invalid transaction v, r, s values")
	ErrUnexpectedProtection = errors.New("transaction type does not supported EIP-155 protected signatures")
	ErrTxTypeNotSupported   = errors.New("transaction type not supported")
	ErrGasFeeCapTooLow      = errors.New("fee cap less than base fee")
	ErrUint256Overflow      = errors.New("bigint overflow, too large for uint256")
	errShortTypedTx         = errors.New("typed transaction too short")
	errInvalidYParity       = errors.New("'yParity' field must be 0 or 1")
	errVYParityMismatch     = errors.New("'v' and 'yParity' fields do not match")
	errVYParityMissing      = errors.New("missing 'yParity' or 'v' field in transaction")
)

// Transaction types.
const (
	LegacyTxType     = 0x00
	AccessListTxType = 0x01
	DynamicFeeTxType = 0x02
	SetCodeTxType    = 0x04
)

// Transaction is an Ethereum transaction.
type Transaction struct {
	inner TxData    // Consensus contents of a transaction
	time  time.Time // Time first seen locally (spam avoidance)

	// caches
	hash atomic.Pointer[common.Hash]
	size atomic.Uint64
	from atomic.Pointer[sigCache]
}

// NewTx creates a new transaction.
func NewTx(inner TxData) *Transaction {
	tx := new(Transaction)
	tx.setDecoded(inner.copy(), 0)
	return tx
}

// TxData is the underlying data of a transaction.
//
// This is implemented by LegacyTx and AccessListTx.
type TxData interface {
	txType() byte // returns the type ID
	copy() TxData // creates a deep copy and initializes all fields

	chainID() *big.Int
	accessList() AccessList
	data() []byte
	gas() uint64
	gasPrice() *big.Int
	gasTipCap() *big.Int
	gasFeeCap() *big.Int
	value() *big.Int
	nonce() uint64
	to() *common.Address

	rawSignatureValues() (v, r, s *big.Int)
	setSignatureValues(chainID, v, r, s *big.Int)

	// effectiveGasPrice computes the gas price paid by the transaction, given
	// the inclusion block baseFee.
	//
	// Unlike other TxData methods, the returned *big.Int should be an independent
	// copy of the computed value, i.e. callers are allowed to mutate the result.
	// Method implementations can use 'dst' to store the result.
	effectiveGasPrice(dst *big.Int, baseFee *big.Int) *big.Int

	encode(*bytes.Buffer) error
	decode([]byte) error
}

// EncodeRLP implements rlp.Encoder
func (tx *Transaction) EncodeRLP(w io.Writer) error {
	if tx.Type() == LegacyTxType {
		return rlp.Encode(w, tx.inner)
	}
	// It's an EIP-2718 typed TX envelope.
	buf := encodeBufferPool.Get().(*bytes.Buffer)
	defer encodeBufferPool.Put(buf)
	buf.Reset()
	if err := tx.encodeTyped(buf); err != nil {
		return err
	}
	return rlp.Encode(w, buf.Bytes())
}

// encodeTyped writes the canonical encoding of a typed transaction to w.
func (tx *Transaction) encodeTyped(w *bytes.Buffer) error {
	w.WriteByte(tx.Type())
	return tx.inner.encode(w)
}

// MarshalBinary returns the canonical encoding of the transaction.
// For legacy transactions, it returns the RLP encoding. For EIP-2718 typed
// transactions, it returns the type and payload.
func (tx *Transaction) MarshalBinary() ([]byte, error) {
	if tx.Type() == LegacyTxType {
		return rlp.EncodeToBytes(tx.inner)
	}
	var buf bytes.Buffer
	err := tx.encodeTyped(&buf)
	return buf.Bytes(), err
}

// DecodeRLP implements rlp.Decoder
func (tx *Transaction) DecodeRLP(s *rlp.Stream) error {
	kind, size, err := s.Kind()
	switch {
	case err != nil:
		return err
	case kind == rlp.List:
		// It's a legacy transaction.
		var inner LegacyTx
		err := s.Decode(&inner)
		if err == nil {
			tx.setDecoded(&inner, rlp.ListSize(size))
		}
		return err
	default:
		// It's an EIP-2718 typed TX envelope.
		var b []byte
		if b, err = s.Bytes(); err != nil {
			return err
		}
		inner, err := tx.decodeTyped(b)
		if err == nil {
			tx.setDecoded(inner, uint64(len(b)))
		}
		return err
	}
}

// UnmarshalBinary decodes the canonical encoding of transactions.
// It supports legacy RLP transactions and EIP2718 typed transactions.
func (tx *Transaction) UnmarshalBinary(b []byte) error {
	if len(b) > 0 && b[0] > 0x7f {
		// It's a legacy transaction.
		var data LegacyTx
		err := rlp.DecodeBytes(b, &data)
		if err != nil {
			return err
		}
		tx.setDecoded(&data, uint64(len(b)))
		return nil
	}
	// It's an EIP2718 typed transaction envelope.
	inner, err := tx.decodeTyped(b)
	if err != nil {
		return err
	}
	tx.setDecoded(inner, uint64(len(b)))
	return nil
}

// decodeTyped decodes a typed transaction from the canonical format.
func (tx *Transaction) decodeTyped(b []byte) (TxData, error) {
	if len(b) <= 1 {
		return nil, errShortTypedTx
	}
	var inner TxData
	switch b[0] {
	case AccessListTxType:
		inner = new(AccessListTx)
	case DynamicFeeTxType:
		inner = new(DynamicFeeTx)
	case SetCodeTxType:
		inner = new(SetCodeTx)
	default:
		return nil, ErrTxTypeNotSupported
	}
	err := inner.decode(b[1:])
	return inner, err
}

// setDecoded sets the inner transaction and size after decoding.
func (tx *Transaction) setDecoded(inner TxData, size uint64) {
	tx.inner = inner
	tx.time = time.Now()
	if size > 0 {
		tx.size.Store(size)
	}
}

func sanityCheckSignature(v *big.Int, r *big.Int, s *big.Int, maybeProtected bool) error {
	if isProtectedV(v) && !maybeProtected {
		return ErrUnexpectedProtection
	}

	var plainV byte
	if isProtectedV(v) {
		chainID := deriveChainId(v).Uint64()
		plainV = byte(v.Uint64() - 35 - 2*chainID)
	} else if maybeProtected {
		// Only EIP-155 signatures can be optionally protected. Since
		// we determined this v value is not protected, it must be a
		// raw 27 or 28.
		plainV = byte(v.Uint64() - 27)
	} else {
		// If the signature is not optionally protected, we assume it
		// must already be equal to the recovery id.
		plainV = byte(v.Uint64())
	}
	if !crypto.ValidateSignatureValues(plainV, r, s, false) {
		return ErrInvalidSig
	}

	return nil
}

func isProtectedV(V *big.Int) bool {
	if V.BitLen() <= 8 {
		v := V.Uint64()
		return v != 27 && v != 28 && v != 1 && v != 0
	}
	// anything not 27 or 28 is considered protected
	return true
}

// Protected says whether the transaction is replay-protected.
func (tx *Transaction) Protected() bool {
	switch tx := tx.inner.(type) {
	case *LegacyTx:
		return tx.V != nil && isProtectedV(tx.V)
	default:
		return true
	}
}

// Type returns the transaction type.
func (tx *Transaction) Type() uint8 {
	return tx.inner.txType()
}

// ChainId returns the EIP155 chain ID of the transaction. The return value will always be
// non-nil. For legacy transactions which are not replay-protected, the return value is
// zero.
func (tx *Transaction) ChainId() *big.Int {
	return tx.inner.chainID()
}

// Data returns the input data of the transaction.
func (tx *Transaction) Data() []byte { return tx.inner.data() }

// AccessList returns the access list of the transaction.
func (tx *Transaction) AccessList() AccessList { return tx.inner.accessList() }

// Gas returns the gas limit of the transaction.
func (tx *Transaction) Gas() uint64 { return tx.inner.gas() }

// GasPrice returns the gas price of the transaction.
func (tx *Transaction) GasPrice() *big.Int { return new(big.Int).Set(tx.inner.gasPrice()) }

// GasPriceIntCmp compares the gas price of the transaction against the given
// price without copying the transaction's own price.
func (tx *Transaction) GasPriceIntCmp(other *big.Int) int {
	return tx.inner.gasPrice().Cmp(other)
}

// GasTipCap returns the gasTipCap per gas of the transaction.
func (tx *Transaction) GasTipCap() *big.Int { return new(big.Int).Set(tx.inner.gasTipCap()) }

// GasFeeCap returns the fee cap per gas of the transaction.
func (tx *Transaction) GasFeeCap() *big.Int { return new(big.Int).Set(tx.inner.gasFeeCap()) }

// Value returns the ether amount of the transaction.
func (tx *Transaction) Value() *big.Int { return new(big.Int).Set(tx.inner.value()) }

// Nonce returns the sender account nonce of the transaction.
func (tx *Transaction) Nonce() uint64 { return tx.inner.nonce() }

// To returns the recipient address of the transaction.
// For contract-creation transactions, To returns nil.
func (tx *Transaction) To() *common.Address {
	return copyAddressPtr(tx.inner.to())
}

func (tx *Transaction) From() *common.Address {
	var signer Signer
	if tx.Protected() {
		signer = LatestSignerForChainID(tx.ChainId())
	} else {
		signer = HomesteadSigner{}
	}
	from, err := Sender(signer, tx)
	if err != nil {
		return nil
	}
	return &from
}

// Cost returns gas * gasPrice + value.
func (tx *Transaction) Cost() *big.Int {
	total := new(big.Int).Mul(tx.GasPrice(), new(big.Int).SetUint64(tx.Gas()))
	total.Add(total, tx.Value())
	return total
}

// RawSignatureValues returns the V, R, S signature values of the transaction.
// The return values should not be modified by the caller.
func (tx *Transaction) RawSignatureValues() (v, r, s *big.Int) {
	return tx.inner.rawSignatureValues()
}

// GasFeeCapCmp compares the fee cap of two transactions.
func (tx *Transaction) GasFeeCapCmp(other *Transaction) int {
	return tx.inner.gasFeeCap().Cmp(other.inner.gasFeeCap())
}

// GasFeeCapIntCmp compares the fee cap of the transaction against the given fee cap.
func (tx *Transaction) GasFeeCapIntCmp(other *big.Int) int {
	return tx.inner.gasFeeCap().Cmp(other)
}

// GasTipCapCmp compares the gasTipCap of two transactions.
func (tx *Transaction) GasTipCapCmp(other *Transaction) int {
	return tx.inner.gasTipCap().Cmp(other.inner.gasTipCap())
}

// GasTipCapIntCmp compares the gasTipCap of the transaction against the given gasTipCap.
func (tx *Transaction) GasTipCapIntCmp(other *big.Int) int {
	return tx.inner.gasTipCap().Cmp(other)
}

// EffectiveGasTip returns the effective miner gasTipCap for the given base fee.
// Note: if the effective gasTipCap would be negative, this method
// returns ErrGasFeeCapTooLow, and value is undefined.
func (tx *Transaction) EffectiveGasTip(baseFee *big.Int) (*big.Int, error) {
	var base *uint256.Int
	if baseFee != nil {
		base = new(uint256.Int)
		if base.SetFromBig(baseFee) {
			return nil, ErrUint256Overflow
		}
	}
	dst := new(uint256.Int)
	err := tx.calcEffectiveGasTip(dst, base)
	return dst.ToBig(), err
}

// calcEffectiveGasTip calculates the effective gas tip of the transaction and
// saves the result to dst.
func (tx *Transaction) calcEffectiveGasTip(dst *uint256.Int, baseFee *uint256.Int) error {
	if baseFee == nil {
		if dst.SetFromBig(tx.inner.gasTipCap()) {
			return ErrUint256Overflow
		}
		return nil
	}

	if dst.SetFromBig(tx.inner.gasFeeCap()) {
		return ErrUint256Overflow
	}
	if dst.Cmp(baseFee) < 0 {
		// Fee cap is less than base fee; avoid unsigned underflow and return a
		// deterministic minimal tip value.
		dst.Clear()
		return ErrGasFeeCapTooLow
	}

	dst.Sub(dst, baseFee)
	gasTipCap := new(uint256.Int)
	if gasTipCap.SetFromBig(tx.inner.gasTipCap()) {
		return ErrUint256Overflow
	}
	if gasTipCap.Cmp(dst) < 0 {
		dst.Set(gasTipCap)
	}
	return nil
}

// EffectiveGasTipValue returns the effective gasTip value for the given base fee,
// even if it would be negative. This can be used for sorting purposes.
func (tx *Transaction) EffectiveGasTipValue(baseFee *big.Int) *big.Int {
	// min(gasTipCap, gasFeeCap - baseFee)
	dst := new(big.Int)
	if baseFee == nil {
		dst.Set(tx.inner.gasTipCap())
		return dst
	}

	dst.Sub(tx.inner.gasFeeCap(), baseFee) // gasFeeCap - baseFee
	gasTipCap := tx.inner.gasTipCap()
	if gasTipCap.Cmp(dst) < 0 { // gasTipCap < (gasFeeCap - baseFee)
		dst.Set(gasTipCap)
	}
	return dst
}

// EffectiveGasTipCmp compares the effective gas tip of tx and other for the
// given base fee. If baseFee is nil, it falls back to comparing gasTipCaps,
// and on internal calculation error it falls back to big.Int comparison.
func (tx *Transaction) EffectiveGasTipCmp(other *Transaction, baseFee *uint256.Int) int {
	if baseFee == nil {
		return tx.GasTipCapCmp(other)
	}
	// Use more efficient internal method.
	txTip, otherTip := new(uint256.Int), new(uint256.Int)
	err1 := tx.calcEffectiveGasTip(txTip, baseFee)
	err2 := other.calcEffectiveGasTip(otherTip, baseFee)
	if err1 != nil || err2 != nil {
		// fall back to big int comparison in case of error
		base := baseFee.ToBig()
		return tx.EffectiveGasTipValue(base).Cmp(other.EffectiveGasTipValue(base))
	}
	return txTip.Cmp(otherTip)
}

// EffectiveGasTipIntCmp compares the effective gasTipCap of a transaction to the given gasTipCap.
func (tx *Transaction) EffectiveGasTipIntCmp(other *uint256.Int, baseFee *uint256.Int) int {
	if baseFee == nil {
		return tx.GasTipCapIntCmp(other.ToBig())
	}
	txTip := new(uint256.Int)
	if err := tx.calcEffectiveGasTip(txTip, baseFee); err != nil {
		// Fall back to big.Int comparison to preserve negative-tip semantics.
		return tx.EffectiveGasTipValue(baseFee.ToBig()).Cmp(other.ToBig())
	}
	return txTip.Cmp(other)
}

// SetCodeAuthorizations returns the authorizations list of the transaction.
func (tx *Transaction) SetCodeAuthorizations() []SetCodeAuthorization {
	setcodetx, ok := tx.inner.(*SetCodeTx)
	if !ok {
		return nil
	}
	return setcodetx.AuthList
}

// SetCodeAuthorities returns a list of each authorization's corresponding authority.
func (tx *Transaction) SetCodeAuthorities() []common.Address {
	setcodetx, ok := tx.inner.(*SetCodeTx)
	if !ok {
		return nil
	}
	auths := make([]common.Address, 0, len(setcodetx.AuthList))
	for _, auth := range setcodetx.AuthList {
		if addr, err := auth.Authority(); err == nil {
			auths = append(auths, addr)
		}
	}
	return auths
}

// SetTime sets the decoding time of a transaction. This is used by tests to set
// arbitrary times and by persistent transaction pools when loading old txs from
// disk.
func (tx *Transaction) SetTime(t time.Time) {
	tx.time = t
}

// Time returns the time when the transaction was first seen on the network. It
// is a heuristic to prefer mining older txs vs new all other things equal.
func (tx *Transaction) Time() time.Time {
	return tx.time
}

// Hash returns the transaction hash.
func (tx *Transaction) Hash() common.Hash {
	if hash := tx.hash.Load(); hash != nil {
		return *hash
	}

	var h common.Hash
	if tx.Type() == LegacyTxType {
		h = rlpHash(tx.inner)
	} else {
		h = prefixedRlpHash(tx.Type(), tx.inner)
	}
	tx.hash.Store(&h)
	return h
}

// Size returns the true encoded storage size of the transaction, either by encoding
// and returning it, or returning a previously cached value.
func (tx *Transaction) Size() uint64 {
	if size := tx.size.Load(); size > 0 {
		return size
	}

	// Cache miss, encode and cache.
	// Note we rely on the assumption that all tx.inner values are RLP-encoded
	c := writeCounter(0)
	rlp.Encode(&c, &tx.inner)
	size := uint64(c)

	// For typed transactions, the encoding also includes the leading type byte.
	if tx.Type() != LegacyTxType {
		size++
	}

	tx.size.Store(size)
	return size
}

func (tx *Transaction) EffectiveGasPrice(dst *big.Int, baseFee *big.Int) *big.Int {
	return tx.inner.effectiveGasPrice(dst, baseFee)
}

// WithSignature returns a new transaction with the given signature.
// This signature needs to be in the [R || S || V] format where V is 0 or 1.
func (tx *Transaction) WithSignature(signer Signer, sig []byte) (*Transaction, error) {
	r, s, v, err := signer.SignatureValues(tx, sig)
	if err != nil {
		return nil, err
	}
	cpy := tx.inner.copy()
	cpy.setSignatureValues(signer.ChainID(), v, r, s)
	return &Transaction{inner: cpy, time: tx.time}, nil
}

// TxCost returns gas * gasPrice + value.
func (tx *Transaction) TxCost(number *big.Int, cfg *params.ChainConfig) *big.Int {
	total := new(big.Int).Mul(params.GetGasPrice(number, cfg), new(big.Int).SetUint64(tx.Gas()))
	total.Add(total, tx.Value())
	return total
}

// IsSpecialTx reports whether a transaction to `to` gets special-transaction
// treatment in block `number`: zero gas price, no fee, signer-only admission and
// first place in blocks. Txs to BlockSigners (0x89) always do. Txs to the
// randomize contract (0x90) only do before TIPRandomizeDisable; from then on it
// is a regular contract and a tx to it pays gas like any other. A nil config
// has no such fork.
func IsSpecialTx(config *params.ChainConfig, number *big.Int, to *common.Address) bool {
	if to == nil {
		return false
	}
	switch *to {
	case common.BlockSignersBinary:
		return true
	case common.RandomizeSMCBinary:
		return config == nil || !config.IsTIPRandomizeDisable(number)
	}
	return false
}

// IsSpecialTransaction reports whether tx gets special-transaction treatment in
// block `number`. See IsSpecialTx.
func (tx *Transaction) IsSpecialTransaction(config *params.ChainConfig, number *big.Int) bool {
	return tx != nil && IsSpecialTx(config, number, tx.To())
}

func (tx *Transaction) IsTradingTransaction() bool {
	to := tx.To()
	return to != nil && *to == common.XDCXAddrBinary
}

func (tx *Transaction) IsLendingTransaction() bool {
	to := tx.To()
	return to != nil && *to == common.XDCXLendingAddressBinary
}

func (tx *Transaction) IsLendingFinalizedTradeTransaction() bool {
	to := tx.To()
	return to != nil && *to == common.XDCXLendingFinalizedTradeAddressBinary
}

func (tx *Transaction) IsSkipNonceTransaction() bool {
	to := tx.To()
	if to == nil {
		return false
	}

	switch *to {
	case common.XDCXAddrBinary,
		common.TradingStateAddrBinary,
		common.XDCXLendingAddressBinary,
		common.XDCXLendingFinalizedTradeAddressBinary:
		return true
	default:
		return false
	}
}

// IsNonEVMTx returns true if the transaction is a "special transaction" that
// does not execute EVM code, but is instead handled by native code.
// Returns false if `tx` is nil or if `tx.To()` is nil.
//
// "Special transactions" are those sent to specific system addresses, which are:
//   - common.BlockSignersBinary
//   - common.XDCXAddrBinary
//   - common.TradingStateAddrBinary
//   - common.XDCXLendingAddressBinary
//   - common.XDCXLendingFinalizedTradeAddressBinary
//
// These addresses are defined in the `common` package.
func (tx *Transaction) IsNonEVMTx() bool {
	if tx == nil {
		return false
	}
	to := tx.To()
	if to == nil {
		return false
	}

	switch *to {
	case common.BlockSignersBinary,
		common.XDCXAddrBinary,
		common.TradingStateAddrBinary,
		common.XDCXLendingAddressBinary,
		common.XDCXLendingFinalizedTradeAddressBinary:
		return true
	default:
		return false
	}
}

const (
	signTxSelectorLen = 4
	signTxWordLen     = 32
	signTxMinDataLen  = signTxSelectorLen + 2*signTxWordLen
)

var signMethodSelector = common.FromHex(common.SignMethod)

// ParseSignTxPayload extracts the signed block number and block hash from
// BlockSigners sign(uint256,bytes32) calldata at fixed offsets [4:36] and [36:68].
// It intentionally accepts payloads longer than 68 bytes (ignoring trailing bytes
// past offset 68), while IsSigningTransaction enforces the exact 68-byte consensus filter.
func ParseSignTxPayload(data []byte) (blockNumber *big.Int, blockHash common.Hash, ok bool) {
	if len(data) < signTxMinDataLen || !bytes.Equal(data[:signTxSelectorLen], signMethodSelector) {
		return nil, common.Hash{}, false
	}
	blockNumber = new(big.Int).SetBytes(data[signTxSelectorLen : signTxSelectorLen+signTxWordLen])
	blockHash = common.BytesToHash(data[signTxSelectorLen+signTxWordLen : signTxMinDataLen])
	return blockNumber, blockHash, true
}

// SigningTxInfo returns the signed block hash and recovered sender of a signing
// transaction, or ok=false if the payload is malformed or sender recovery fails.
func (tx *Transaction) SigningTxInfo() (blockHash common.Hash, from common.Address, ok bool) {
	if tx == nil {
		return common.Hash{}, common.Address{}, false
	}
	to := tx.To()
	if to == nil || *to != common.BlockSignersBinary {
		return common.Hash{}, common.Address{}, false
	}
	_, blockHash, ok = ParseSignTxPayload(tx.Data())
	if !ok {
		return common.Hash{}, common.Address{}, false
	}
	sender := tx.From()
	if sender == nil {
		return common.Hash{}, common.Address{}, false
	}
	return blockHash, *sender, true
}

func (tx *Transaction) IsSigningTransaction() bool {
	to := tx.To()
	if to == nil || *to != common.BlockSignersBinary {
		return false
	}
	data := tx.Data()
	return len(data) == signTxMinDataLen && bytes.Equal(data[:signTxSelectorLen], signMethodSelector)
}

func (tx *Transaction) IsVotingTransaction() (bool, *common.Address) {
	to := tx.To()
	if to == nil || *to != common.MasternodeVotingSMCBinary {
		return false, nil
	}
	var end int
	data := tx.Data()
	method := hexutil.Encode(data[0:4])

	switch method {
	case common.VoteMethod, common.ProposeMethod, common.ResignMethod:
		end = len(data)
	case common.UnvoteMethod:
		end = len(data) - 32
	default:
		return false, nil
	}

	addr := data[end-20 : end]
	m := common.BytesToAddress(addr)
	return true, &m
}

// IsXDCXApplyTransaction reports whether the transaction is an XDCX listing
// apply call for the configured chain.
func (tx *Transaction) IsXDCXApplyTransaction(config *params.ChainConfig) bool {
	if config == nil || config.XDCXListingSMC == (common.Address{}) {
		return false
	}
	to := tx.To()
	if to == nil || *to != config.XDCXListingSMC {
		return false
	}
	data := tx.Data()
	// 4 bytes for function name
	// 32 bytes for 1 parameter
	if len(data) != (32 + 4) {
		return false
	}
	method := hexutil.Encode(data[0:4])
	return method == common.XDCXApplyMethod
}

// IsXDCZApplyTransaction reports whether the transaction is a TRC21 token
// apply call for the configured chain.
func (tx *Transaction) IsXDCZApplyTransaction(config *params.ChainConfig) bool {
	if config == nil || config.TRC21IssuerSMC == (common.Address{}) {
		return false
	}
	to := tx.To()
	if to == nil || *to != config.TRC21IssuerSMC {
		return false
	}
	data := tx.Data()
	// 4 bytes for function name
	// 32 bytes for 1 parameter
	if len(data) != (32 + 4) {
		return false
	}
	method := hexutil.Encode(data[0:4])
	return method == common.XDCZApplyMethod
}

func (tx *Transaction) String() string {
	var from, to string

	sender := tx.From()
	if sender != nil {
		from = fmt.Sprintf("%x", sender[:])
	} else {
		from = "[invalid sender]"
	}

	receiver := tx.To()
	if receiver == nil {
		to = "[contract creation]"
	} else {
		to = fmt.Sprintf("%x", receiver[:])
	}

	enc, _ := rlp.EncodeToBytes(tx.Data())
	v, r, s := tx.RawSignatureValues()

	return fmt.Sprintf(`
	TX(%x)
	Contract: %v
	From:     %s
	To:       %s
	Nonce:    %v
	GasPrice: %#x
	GasLimit  %#x
	Value:    %#x
	Data:     %#x
	V:        %#x
	R:        %#x
	S:        %#x
	Hex:      %x
`,
		tx.Hash(),
		receiver == nil,
		from,
		to,
		tx.Nonce(),
		tx.GasPrice(),
		tx.Gas(),
		tx.Value(),
		tx.Data(),
		v,
		r,
		s,
		enc,
	)
}

// Transactions is a Transaction slice type for basic sorting.
type Transactions []*Transaction

// Len returns the length of s.
func (s Transactions) Len() int { return len(s) }

// EncodeIndex encodes the i'th transaction to w. Note that this does not check for errors
// because we assume that *Transaction will only ever contain valid txs that were either
// constructed by decoding or via public API in this package.
func (s Transactions) EncodeIndex(i int, w *bytes.Buffer) {
	tx := s[i]
	if tx.Type() == LegacyTxType {
		rlp.Encode(w, tx.inner)
	} else {
		tx.encodeTyped(w)
	}
}

// TxDifference returns a new set t which is the difference between a to b.
func TxDifference(a, b Transactions) (keep Transactions) {
	keep = make(Transactions, 0, len(a))

	remove := make(map[common.Hash]struct{}, len(b))
	for _, tx := range b {
		remove[tx.Hash()] = struct{}{}
	}

	for _, tx := range a {
		if _, ok := remove[tx.Hash()]; !ok {
			keep = append(keep, tx)
		}
	}

	return keep
}

// HashDifference returns a new set of hashes that are present in a but not in b.
func HashDifference(a, b []common.Hash) []common.Hash {
	keep := make([]common.Hash, 0, len(a))

	remove := make(map[common.Hash]struct{}, len(b))
	for _, hash := range b {
		remove[hash] = struct{}{}
	}

	for _, hash := range a {
		if _, ok := remove[hash]; !ok {
			keep = append(keep, hash)
		}
	}

	return keep
}

// TxByNonce implements the sort interface to allow sorting a list of transactions
// by their nonces. This is usually only useful for sorting transactions from a
// single account, otherwise a nonce comparison doesn't make much sense.
type TxByNonce Transactions

func (s TxByNonce) Len() int           { return len(s) }
func (s TxByNonce) Less(i, j int) bool { return s[i].Nonce() < s[j].Nonce() }
func (s TxByNonce) Swap(i, j int)      { s[i], s[j] = s[j], s[i] }

// copyAddressPtr copies an address.
func copyAddressPtr(a *common.Address) *common.Address {
	if a == nil {
		return nil
	}
	cpy := *a
	return &cpy
}
