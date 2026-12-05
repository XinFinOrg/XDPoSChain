package core

import "github.com/XinFinOrg/XDPoSChain/core/types"

// GuardUnanchoredEpochSwitches exposes the check the seal-free re-executions run
// (reimportPrunedAncestors, getResultBlock) to the tests in package core_test,
// which build real XDPoS v2 chains through consensus/tests/engine_v2_tests.
// Package core cannot import that helper itself: it imports core.
func (bc *BlockChain) GuardUnanchoredEpochSwitches(blocks types.Blocks) error {
	return bc.guardUnanchoredEpochSwitches(blocks)
}
