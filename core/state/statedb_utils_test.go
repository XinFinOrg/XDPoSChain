package state

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

func TestGetCandidateOwner(t *testing.T) {
	statedb, err := New(types.EmptyRootHash, NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("New StateDB: %v", err)
	}

	candidate := common.HexToAddress("0x1111111111111111111111111111111111111111")
	wantOwner := common.HexToAddress("0x2222222222222222222222222222222222222222")
	unregistered := common.HexToAddress("0x3333333333333333333333333333333333333333")

	slot := slotValidatorMapping["validatorsState"]
	loc := GetLocMappingAtKey(candidate.Hash(), slot)
	statedb.SetState(common.MasternodeVotingSMCBinary, common.BigToHash(loc), common.BytesToHash(wantOwner.Bytes()))

	if got := statedb.GetCandidateOwner(candidate); got != wantOwner {
		t.Fatalf("GetCandidateOwner(%s) = %s, want %s", candidate.Hex(), got.Hex(), wantOwner.Hex())
	}

	// XDCValidator packs bool isCandidate at byte 11 alongside address owner in bytes [12:32].
	packed := common.BytesToHash(wantOwner.Bytes())
	packed[11] = 0x01
	statedb.SetState(common.MasternodeVotingSMCBinary, common.BigToHash(loc), packed)
	if got := statedb.GetCandidateOwner(candidate); got != wantOwner {
		t.Fatalf("GetCandidateOwner(%s) with packed isCandidate = %s, want %s", candidate.Hex(), got.Hex(), wantOwner.Hex())
	}

	if got := statedb.GetCandidateOwner(unregistered); got != (common.Address{}) {
		t.Fatalf("GetCandidateOwner(unregistered) = %s, want zero address", got.Hex())
	}
}
