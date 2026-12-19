// Copyright 2021 The go-ethereum Authors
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
	"math/big"
	"reflect"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

type devnull struct{ len int }

func (d *devnull) Write(p []byte) (int, error) {
	d.len += len(p)
	return len(p), nil
}

func BenchmarkEncodeRLP(b *testing.B) {
	benchRLP(b, true)
}

func BenchmarkDecodeRLP(b *testing.B) {
	benchRLP(b, false)
}

func benchRLP(b *testing.B, encode bool) {
	key, _ := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	to := common.HexToAddress("0x00000000000000000000000000000000deadbeef")
	signer := NewLondonSigner(big.NewInt(1337))
	for _, tc := range []struct {
		name string
		obj  interface{}
	}{
		{
			"legacy-header",
			&Header{
				Difficulty: big.NewInt(10000000000),
				Number:     big.NewInt(1000),
				GasLimit:   8_000_000,
				GasUsed:    8_000_000,
				Time:       555,
				Extra:      make([]byte, 32),
			},
		},
		{
			"london-header",
			&Header{
				Difficulty: big.NewInt(10000000000),
				Number:     big.NewInt(1000),
				GasLimit:   8_000_000,
				GasUsed:    8_000_000,
				Time:       555,
				Extra:      make([]byte, 32),
				BaseFee:    big.NewInt(10000000000),
			},
		},
		{
			"receipt-for-storage",
			&ReceiptForStorage{
				Status:            ReceiptStatusSuccessful,
				CumulativeGasUsed: 0x888888888,
				Logs:              make([]*Log, 0),
			},
		},
		{
			"receipt-full",
			&Receipt{
				Status:            ReceiptStatusSuccessful,
				CumulativeGasUsed: 0x888888888,
				Logs:              make([]*Log, 0),
			},
		},
		{
			"legacy-transaction",
			MustSignNewTx(key, signer,
				&LegacyTx{
					Nonce:    1,
					GasPrice: big.NewInt(500),
					Gas:      1000000,
					To:       &to,
					Value:    big.NewInt(1),
				}),
		},
		{
			"access-transaction",
			MustSignNewTx(key, signer,
				&AccessListTx{
					Nonce:    1,
					GasPrice: big.NewInt(500),
					Gas:      1000000,
					To:       &to,
					Value:    big.NewInt(1),
				}),
		},
		{
			"1559-transaction",
			MustSignNewTx(key, signer,
				&DynamicFeeTx{
					Nonce:     1,
					Gas:       1000000,
					To:        &to,
					Value:     big.NewInt(1),
					GasTipCap: big.NewInt(500),
					GasFeeCap: big.NewInt(500),
				}),
		},
	} {
		if encode {
			b.Run(tc.name, func(b *testing.B) {
				b.ReportAllocs()
				var null = &devnull{}
				for b.Loop() {
					rlp.Encode(null, tc.obj)
				}
				b.SetBytes(int64(null.len / b.N))
			})
		} else {
			data, _ := rlp.EncodeToBytes(tc.obj)
			// Test decoding
			b.Run(tc.name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if err := rlp.DecodeBytes(data, tc.obj); err != nil {
						b.Fatal(err)
					}
				}
				b.SetBytes(int64(len(data)))
			})
		}
	}
}

// reflectionMirror returns a method-less copy of obj's struct value, i.e. the
// encoding path that the generated EncodeRLP methods replaced.
func reflectionMirror(obj interface{}) reflect.Value {
	v := reflect.ValueOf(obj).Elem()
	typ := v.Type()
	fields := make([]reflect.StructField, typ.NumField())
	for i := range fields {
		f := typ.Field(i)
		fields[i] = reflect.StructField{Name: f.Name, Type: f.Type, Tag: f.Tag}
	}
	mirror := reflect.New(reflect.StructOf(fields)).Elem()
	for i := 0; i < typ.NumField(); i++ {
		mirror.Field(i).Set(v.Field(i))
	}
	return mirror
}

// reflectionEncode encodes obj with the rlp package's reflection encoder.
func reflectionEncode(t *testing.T, obj interface{}) []byte {
	t.Helper()
	enc, err := rlp.EncodeToBytes(reflectionMirror(obj).Addr().Interface())
	if err != nil {
		t.Fatalf("reflection encoding failed: %v", err)
	}
	return enc
}

// checkEncoding asserts that obj's EncodeRLP method produces exactly the bytes of
// the reflection encoder, and returns the encoding.
func checkEncoding(t *testing.T, obj interface{}) []byte {
	t.Helper()
	have, err := rlp.EncodeToBytes(obj)
	if err != nil {
		t.Fatalf("generated encoding failed: %v", err)
	}
	want := reflectionEncode(t, obj)
	if !bytes.Equal(have, want) {
		t.Fatalf("generated encoding differs from reflection encoding\nhave: %x\nwant: %x", have, want)
	}
	return have
}

// checkNegativeEncoding asserts that both the generated encoder and the reflection
// encoder reject obj with rlp.ErrNegativeBigInt.
func checkNegativeEncoding(t *testing.T, obj interface{}) {
	t.Helper()
	if _, err := rlp.EncodeToBytes(obj); !errors.Is(err, rlp.ErrNegativeBigInt) {
		t.Fatalf("generated encoding error = %v, want %v", err, rlp.ErrNegativeBigInt)
	}
	if _, err := rlp.EncodeToBytes(reflectionMirror(obj).Addr().Interface()); !errors.Is(err, rlp.ErrNegativeBigInt) {
		t.Fatalf("reflection encoding error = %v, want %v", err, rlp.ErrNegativeBigInt)
	}
}

// TestHeaderEncodeRLPEquivalence checks that the generated Header encoder still
// produces the reflection encoding, and that Header.Hash() is the hash of it.
func TestHeaderEncodeRLPEquivalence(t *testing.T) {
	newHeader := func() *Header {
		return &Header{
			ParentHash:  common.HexToHash("0x01"),
			UncleHash:   common.HexToHash("0x02"),
			Coinbase:    common.HexToAddress("0x00000000000000000000000000000000deadbeef"),
			Root:        common.HexToHash("0x03"),
			TxHash:      common.HexToHash("0x04"),
			ReceiptHash: common.HexToHash("0x05"),
			Difficulty:  big.NewInt(10000000000),
			Number:      big.NewInt(1000),
			GasLimit:    8_000_000,
			GasUsed:     21000,
			Time:        555,
			Extra:       []byte("xdc"),
			MixDigest:   common.HexToHash("0x06"),
			Nonce:       BlockNonce{1, 2, 3, 4, 5, 6, 7, 8},
			Validators:  []byte{0x01, 0x02},
			Validator:   []byte{0x03},
			Penalties:   []byte{0x04, 0x05, 0x06},
		}
	}
	for _, tc := range []struct {
		name string
		mod  func(*Header)
	}{
		{"all-zero", func(h *Header) { *h = Header{} }},
		{"populated", func(h *Header) {}},
		{"basefee-nil", func(h *Header) { h.BaseFee = nil }},
		{"basefee-zero", func(h *Header) { h.BaseFee = new(big.Int) }},
		{"basefee-small", func(h *Header) { h.BaseFee = big.NewInt(1) }},
		{"basefee-2^100", func(h *Header) { h.BaseFee = new(big.Int).Lsh(big.NewInt(1), 100) }},
		{"difficulty-above-64bit", func(h *Header) { h.Difficulty = new(big.Int).Lsh(big.NewInt(1), 100) }},
		{"extra-one-byte-0x7f", func(h *Header) { h.Extra = []byte{0x7f} }},
		{"extra-one-byte-0x80", func(h *Header) { h.Extra = []byte{0x80} }},
		{"extra-empty", func(h *Header) { h.Extra = []byte{} }},
		{"extra-70000-bytes", func(h *Header) { h.Extra = make([]byte, 70000) }},
		{"validators-nil", func(h *Header) { h.Validators, h.Validator, h.Penalties = nil, nil, nil }},
		{"validators-empty", func(h *Header) { h.Validators, h.Validator, h.Penalties = []byte{}, []byte{}, []byte{} }},
		{"difficulty-and-number-nil", func(h *Header) { h.Difficulty, h.Number = nil, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHeader()
			tc.mod(h)
			enc := checkEncoding(t, h)
			if have, want := h.Hash(), crypto.Keccak256Hash(enc); have != want {
				t.Fatalf("Header.Hash mismatch: have %x want %x", have, want)
			}
		})
	}
}

// TestStateAccountEncodeRLPEquivalence checks that the generated StateAccount
// encoder still produces the reflection encoding.
func TestStateAccountEncodeRLPEquivalence(t *testing.T) {
	for _, tc := range []struct {
		name string
		acct *StateAccount
	}{
		{"empty", NewEmptyStateAccount()},
		{"nil-balance", &StateAccount{Root: EmptyRootHash}},
		{"zero-balance", &StateAccount{Balance: new(big.Int), Root: EmptyRootHash, CodeHash: EmptyCodeHash.Bytes()}},
		{"small", &StateAccount{Nonce: 1, Balance: big.NewInt(1), Root: common.HexToHash("0x01"), CodeHash: []byte{0x60, 0x00}}},
		{"large-balance", &StateAccount{Nonce: 1 << 40, Balance: new(big.Int).Lsh(big.NewInt(1), 200), Root: common.HexToHash("0x02"), CodeHash: []byte{0xff}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkEncoding(t, tc.acct)
		})
	}
}

// TestNegativeBigIntRejected checks that the negative big.Int guard of the
// generated encoders still reports rlp.ErrNegativeBigInt, like the reflection
// encoder does.
func TestNegativeBigIntRejected(t *testing.T) {
	newHeader := func() *Header {
		return &Header{Difficulty: big.NewInt(1), Number: big.NewInt(1)}
	}
	for _, tc := range []struct {
		name string
		obj  interface{}
	}{
		{"header-difficulty", func() *Header { h := newHeader(); h.Difficulty = big.NewInt(-1); return h }()},
		{"header-number", func() *Header { h := newHeader(); h.Number = big.NewInt(-1); return h }()},
		{"header-basefee", func() *Header { h := newHeader(); h.BaseFee = big.NewInt(-1); return h }()},
		{"state-account-balance", &StateAccount{Balance: big.NewInt(-1), Root: EmptyRootHash}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkNegativeEncoding(t, tc.obj)
		})
	}
}

// TestLogEncodeRLPEquivalence checks that consensus and storage log encodings match
// the reflection encoding of rlpLog and do not include the derived fields.
func TestLogEncodeRLPEquivalence(t *testing.T) {
	log := &Log{
		Address:     common.HexToAddress("0x01"),
		Topics:      []common.Hash{common.HexToHash("0xaa"), common.HexToHash("0xbb")},
		Data:        []byte{0x01, 0x02, 0x03},
		BlockNumber: 7,
		TxHash:      common.HexToHash("0xcc"),
		TxIndex:     2,
		BlockHash:   common.HexToHash("0xdd"),
		Index:       5,
	}
	want := reflectionEncode(t, &rlpLog{Address: log.Address, Topics: log.Topics, Data: log.Data})
	for _, tc := range []struct {
		name string
		obj  interface{}
	}{
		{"log", log},
		{"log-for-storage", (*LogForStorage)(log)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			have, err := rlp.EncodeToBytes(tc.obj)
			if err != nil {
				t.Fatalf("encoding failed: %v", err)
			}
			if !bytes.Equal(have, want) {
				t.Fatalf("encoding differs from rlpLog reflection encoding\nhave: %x\nwant: %x", have, want)
			}
		})
	}
}

// TestReceiptForStorageEncodeRLPEquivalence checks that ReceiptForStorage's
// streaming encoder matches the previous storedReceiptRLP path for both status
// forms, non-empty post state and logs with non-zero derived fields.
func TestReceiptForStorageEncodeRLPEquivalence(t *testing.T) {
	newLog := func(i int) *Log {
		return &Log{
			Address:     common.BigToAddress(big.NewInt(int64(i))),
			Topics:      []common.Hash{common.BigToHash(big.NewInt(int64(i)))},
			Data:        []byte{byte(i)},
			BlockNumber: uint64(i),
			TxHash:      common.BigToHash(big.NewInt(int64(i))),
			TxIndex:     uint(i),
			BlockHash:   common.BigToHash(big.NewInt(int64(i + 100))),
			Index:       uint(i),
		}
	}
	logs := []*Log{newLog(1), newLog(2), newLog(3)}
	postState := common.HexToHash("0x1234")

	// reference reproduces the encoding the old EncodeRLP produced.
	reference := func(t *testing.T, r *ReceiptForStorage) []byte {
		t.Helper()
		enc := &storedReceiptRLP{
			PostStateOrStatus: (*Receipt)(r).statusEncoding(),
			CumulativeGasUsed: r.CumulativeGasUsed,
			Logs:              make([]*LogForStorage, len(r.Logs)),
		}
		for i, log := range r.Logs {
			enc.Logs[i] = (*LogForStorage)(log)
		}
		b, err := rlp.EncodeToBytes(enc)
		if err != nil {
			t.Fatalf("reference encoding failed: %v", err)
		}
		return b
	}
	for _, tc := range []struct {
		name string
		r    *ReceiptForStorage
	}{
		{"successful-empty", &ReceiptForStorage{Status: ReceiptStatusSuccessful}},
		{"failed-empty", &ReceiptForStorage{Status: ReceiptStatusFailed}},
		{"successful-logs", &ReceiptForStorage{Status: ReceiptStatusSuccessful, CumulativeGasUsed: 21000, Logs: logs}},
		{"failed-logs", &ReceiptForStorage{Status: ReceiptStatusFailed, CumulativeGasUsed: 42000, Logs: logs}},
		{"poststate-logs", &ReceiptForStorage{PostState: postState[:], CumulativeGasUsed: 0x888888888, Logs: logs}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			have, err := rlp.EncodeToBytes(tc.r)
			if err != nil {
				t.Fatalf("generated encoding failed: %v", err)
			}
			want := reference(t, tc.r)
			if !bytes.Equal(have, want) {
				t.Fatalf("encoding differs from storedReceiptRLP encoding\nhave: %x\nwant: %x", have, want)
			}
		})
	}
}
