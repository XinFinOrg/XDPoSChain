package utils

import (
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func TestSwitchBlockPinCheck(t *testing.T) {
	pinned := &types.Header{Number: big.NewInt(900), Extra: []byte("honest")}
	forged := &types.Header{Number: big.NewInt(900), Extra: []byte("forged")}
	pin := SwitchBlockPin{Number: 900, Hash: pinned.Hash(), Set: true}

	if err := pin.Check(pinned); err != nil {
		t.Fatalf("pinned header refused: %v", err)
	}
	if err := pin.Check(forged); !errors.Is(err, ErrV2SwitchBlockMismatch) {
		t.Fatalf("forged switch header error = %v, want %v", err, ErrV2SwitchBlockMismatch)
	}
	if err := pin.Check(&types.Header{Number: big.NewInt(901)}); err != nil {
		t.Fatalf("a header at another height was refused: %v", err)
	}
	if err := (SwitchBlockPin{}).Check(forged); err != nil {
		t.Fatalf("the zero pin refused a header: %v", err)
	}
}

// apothemSwitchHeaderJSON is Apothem block 56828700, the v2 switch block, as
// eth_getBlockByNumber returns it from erpc.apothem.network,
// rpc.apothem.network and apothem.xdcrpc.com, without the fields that are not
// part of the header.
const apothemSwitchHeaderJSON = `
{
  "parentHash": "0x70385f93ad455cddd8dfa72400a9ce34b751d698c52eea37bfe103e0ec438e63",
  "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
  "miner": "0x0000000000000000000000000000000000000000",
  "stateRoot": "0x425aa61465e293f9282d297095db05d7525e2b2777f4ed1cea87036f34e4f3ee",
  "transactionsRoot": "0x86726dace267a43efb338eea09b809e227df399941e4faacf14f520b3cc72eee",
  "receiptsRoot": "0xbcd2a51669cdca54e5f28517bcd09ca95007951a7d7ec181cb3f361f783cde4a",
  "logsBloom": "0x01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000800000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000",
  "difficulty": "0xd",
  "number": "0x363231c",
  "gasLimit": "0x1908b100",
  "gasUsed": "0x0",
  "timestamp": "0x65515baa",
  "extraData": "0xd78301040a8358444388676f312e32312e34856c696e75780000000000000000219ad4fc274b5c82bca6600f32ebd6063feb683740964fcdd7cd130d6938976b06885d1a914480b445afe257f28f70333d91b2978d7d4d0013d04c4859ebbff1abd4c9307b745b23bdd73e4fbffd64e97f77fff1df908bcf4795c20a3291b013735dceb190c87c9ff588e9268a1c7c79a5986886e98c2f049c712e7769bb70b4f0618af7acebd32670657ff6ce04ae211d19b8138c7783964aaa1f7addd22275d03da188bb791ef1dfc7638302b51a6a30ee83fcda133da5981bf90e51c35e9dfe5b9f604d65ce47e60986d35497291dde76c066df27d56f153cbf06e65f06590ee4ed6d814309e5fa014b642b9272bdebb849cfe83c46c68ba4c2d6f07a16bca991ea79e5aeb973077ed61c2bbcf5540c216ee37dda6102460faee4956d4d62712988db490650bd3c77e35d5c4b4023098a0899ae827bd19277c76c0e3103226dee8f6a01",
  "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "nonce": "0x0000000000000000",
  "validators": "0x00003131000000340000313200003130000000350000003000000037000000380000003300000031000000390000003200000036",
  "validator": "0xe0d41cec0afb69072898c8401719a4959575beb9f88e7966f8b8f1d68125c4896fe95712eded38c2eb3ee14b7bb9918e103dc40841654ca499a309da1c66fca500",
  "penalties": "0x"
}
`

// TestSwitchBlockPinAcceptsApothemSwitchHeader checks that the canonical
// Apothem v2 switch header hashes to the pinned hash and passes the pin.
func TestSwitchBlockPinAcceptsApothemSwitchHeader(t *testing.T) {
	var header types.Header
	if err := json.Unmarshal([]byte(apothemSwitchHeaderJSON), &header); err != nil {
		t.Fatalf("decoding the Apothem switch header: %v", err)
	}
	if hash := header.Hash(); hash != params.TestnetV2SwitchBlockHash {
		t.Fatalf("Apothem switch header hash = %s, want %s", hash.Hex(), params.TestnetV2SwitchBlockHash.Hex())
	}
	pin := NewSwitchBlockPin(params.TestnetChainConfig)
	if !pin.Set || pin.Number != header.Number.Uint64() {
		t.Fatalf("Apothem pin = %+v, want block %d", pin, header.Number.Uint64())
	}
	if err := pin.Check(&header); err != nil {
		t.Fatalf("canonical Apothem switch header refused: %v", err)
	}
}
