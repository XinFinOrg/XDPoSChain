package types

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

func makeSignTxData(blockNum *big.Int, blockHash common.Hash, trailing []byte) []byte {
	data := append([]byte{}, common.FromHex(common.SignMethod)...)
	data = append(data, common.LeftPadBytes(blockNum.Bytes(), 32)...)
	data = append(data, common.LeftPadBytes(blockHash.Bytes(), 32)...)
	return append(data, trailing...)
}

func TestParseSignTxPayload(t *testing.T) {
	wantNum := big.NewInt(12345)
	wantHash := common.HexToHash("0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff")

	t.Run("standard 68-byte payload", func(t *testing.T) {
		num, hash, ok := ParseSignTxPayload(makeSignTxData(wantNum, wantHash, nil))
		if !ok {
			t.Fatal("expected valid payload")
		}
		if num.Cmp(wantNum) != 0 {
			t.Fatalf("blockNumber = %v, want %v", num, wantNum)
		}
		if hash != wantHash {
			t.Fatalf("blockHash = %s, want %s", hash.Hex(), wantHash.Hex())
		}
	})

	t.Run("extended payload ignores trailing bytes past offset 68", func(t *testing.T) {
		trailing := common.HexToHash("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef").Bytes()
		num, hash, ok := ParseSignTxPayload(makeSignTxData(wantNum, wantHash, trailing))
		if !ok {
			t.Fatal("expected extended payload to parse fixed offsets")
		}
		if num.Cmp(wantNum) != 0 {
			t.Fatalf("blockNumber = %v, want %v", num, wantNum)
		}
		if hash != wantHash {
			t.Fatalf("blockHash = %s, want %s (must not tail-slice trailing bytes)", hash.Hex(), wantHash.Hex())
		}
	})

	t.Run("short payload rejected", func(t *testing.T) {
		for _, length := range []int{0, 3, 4, 35, 67} {
			data := makeSignTxData(wantNum, wantHash, nil)[:length]
			if _, _, ok := ParseSignTxPayload(data); ok {
				t.Fatalf("expected length %d payload to be rejected", length)
			}
		}
	})

	t.Run("wrong selector rejected", func(t *testing.T) {
		data := makeSignTxData(wantNum, wantHash, nil)
		data[0] ^= 0xff
		if _, _, ok := ParseSignTxPayload(data); ok {
			t.Fatal("expected wrong selector to be rejected")
		}
	})
}

func TestTransactionSigningTxInfo(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	wantSender := crypto.PubkeyToAddress(key.PublicKey)
	wantHash := common.HexToHash("0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
	validData := makeSignTxData(big.NewInt(900), wantHash, nil)

	t.Run("nil tx", func(t *testing.T) {
		var tx *Transaction
		if _, _, ok := tx.SigningTxInfo(); ok {
			t.Fatal("expected ok=false for nil tx")
		}
	})

	t.Run("unsigned tx returns ok=false without panicking", func(t *testing.T) {
		tx := NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), validData)
		if tx.From() != nil {
			t.Fatal("precondition: unsigned tx should have nil From()")
		}
		if _, _, ok := tx.SigningTxInfo(); ok {
			t.Fatal("expected ok=false for unsigned tx")
		}
	})

	t.Run("uncached EIP-155 signed tx recovers sender", func(t *testing.T) {
		unsigned := NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), validData)
		signed, err := SignTx(unsigned, NewEIP155Signer(big.NewInt(50)), key)
		if err != nil {
			t.Fatal(err)
		}
		// Freshly decoded / uncached tx (no cached sender on `signed`).
		hash, from, ok := signed.SigningTxInfo()
		if !ok {
			t.Fatal("expected ok=true for valid signed tx")
		}
		if hash != wantHash || from != wantSender {
			t.Fatalf("got (%s, %s), want (%s, %s)", hash.Hex(), from.Hex(), wantHash.Hex(), wantSender.Hex())
		}
	})

	t.Run("uncached Homestead signed tx recovers sender", func(t *testing.T) {
		unsigned := NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), validData)
		signed, err := SignTx(unsigned, HomesteadSigner{}, key)
		if err != nil {
			t.Fatal(err)
		}
		hash, from, ok := signed.SigningTxInfo()
		if !ok {
			t.Fatal("expected ok=true for valid Homestead signed tx")
		}
		if hash != wantHash || from != wantSender {
			t.Fatalf("got (%s, %s), want (%s, %s)", hash.Hex(), from.Hex(), wantHash.Hex(), wantSender.Hex())
		}
	})

	t.Run("malformed payload rejected even with valid signature", func(t *testing.T) {
		unsigned := NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), []byte{0x01, 0x02})
		signed, err := SignTx(unsigned, NewEIP155Signer(big.NewInt(50)), key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, ok := signed.SigningTxInfo(); ok {
			t.Fatal("expected ok=false for malformed payload")
		}
	})

	t.Run("non-BlockSigners recipient rejected", func(t *testing.T) {
		unsigned := NewTransaction(0, common.Address{0x99}, big.NewInt(0), 200_000, big.NewInt(0), validData)
		signed, err := SignTx(unsigned, NewEIP155Signer(big.NewInt(50)), key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, ok := signed.SigningTxInfo(); ok {
			t.Fatal("expected ok=false for non-BlockSigners recipient")
		}
	})
}

func TestIsSigningTransaction(t *testing.T) {
	wantHash := common.HexToHash("0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff")
	validData := makeSignTxData(big.NewInt(900), wantHash, nil)
	extendedData := makeSignTxData(big.NewInt(900), wantHash, []byte{0x01})

	tests := []struct {
		name string
		tx   *Transaction
		want bool
	}{
		{
			name: "valid 68-byte signing tx",
			tx:   NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), validData),
			want: true,
		},
		{
			name: "extended >68-byte payload rejected by IsSigningTransaction",
			tx:   NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), extendedData),
			want: false,
		},
		{
			name: "contract creation rejected",
			tx:   NewContractCreation(0, big.NewInt(0), 200_000, big.NewInt(0), validData),
			want: false,
		},
		{
			name: "wrong recipient rejected",
			tx:   NewTransaction(0, common.Address{0x01}, big.NewInt(0), 200_000, big.NewInt(0), validData),
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.tx.IsSigningTransaction(); got != tt.want {
				t.Fatalf("IsSigningTransaction() = %v, want %v", got, tt.want)
			}
		})
	}
}
