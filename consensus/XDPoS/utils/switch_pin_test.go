package utils

import (
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/types"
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
