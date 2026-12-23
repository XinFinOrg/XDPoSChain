package engine_v2

import (
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

/*
	Testing tools
*/

func (x *XDPoS_v2) SetNewRoundFaker(blockChainReader consensus.ChainReader, newRound types.Round, resetTimer bool) {
	x.lock.Lock()
	defer x.lock.Unlock()
	// Reset a bunch of things
	if resetTimer {
		x.timeoutWorker.Reset(blockChainReader, 0, 0)
	}
	x.currentRound = newRound
	x.relayRound.Store(uint64(newRound))
}

// PurgeCachesFaker drops the cached gap snapshots and verified headers, so the
// next snapshot lookup reads the database and the next verification runs its
// checks. For tests only.
func (x *XDPoS_v2) PurgeCachesFaker() {
	x.snapshots.Purge()
	x.verifiedHeaders.Purge()
}

// for test only
func (x *XDPoS_v2) ProcessQCFaker(chain consensus.ChainReader, qc *types.QuorumCert) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	return x.processQC(chain, qc)
}

// SetHighestCommitBlockFaker sets the committed block, for tests only.
func (x *XDPoS_v2) SetHighestCommitBlockFaker(info *types.BlockInfo) {
	x.lock.Lock()
	defer x.lock.Unlock()
	x.publishCommittedBlock(info)
}

// GetCurrentConfigFaker returns the v2 config the engine applies. The engine
// holds its own copy, so this is not the chain reader's Config().
func (x *XDPoS_v2) GetCurrentConfigFaker() *params.V2Config {
	if x.config == nil || x.config.V2 == nil {
		return nil
	}
	return x.config.V2.GetCurrentConfig()
}

// Utils for test to check currentRound value
func (x *XDPoS_v2) GetCurrentRoundFaker() types.Round {
	x.lock.RLock()
	defer x.lock.RUnlock()
	return x.currentRound
}

// Utils for test to get current Pool size
func (x *XDPoS_v2) GetVotePoolSizeFaker(vote *types.Vote) int {
	return x.votePool.Size(vote.PoolKey())
}

// Utils for test to get Timeout Pool Size
func (x *XDPoS_v2) GetTimeoutPoolSizeFaker(timeout *types.Timeout) int {
	return x.timeoutPool.Size(timeout.PoolKey())
}

// WARN: This function is designed for testing purpose only!
// Utils for test to check currentRound values
func (x *XDPoS_v2) GetPropertiesFaker() (types.Round, *types.QuorumCert, *types.QuorumCert, *types.TimeoutCert, types.Round, *types.BlockInfo) {
	x.lock.RLock()
	defer x.lock.RUnlock()
	return x.currentRound, x.lockQuorumCert, x.highestQuorumCert, x.highestTimeoutCert, x.highestVotedRound, x.highestCommitBlock.Load()
}

// WARN: This function is designed for testing purpose only!
// Utils for tests to set engine specific values
func (x *XDPoS_v2) SetPropertiesFaker(highestQC *types.QuorumCert, highestTC *types.TimeoutCert) {
	x.lock.Lock()
	defer x.lock.Unlock()
	x.highestQuorumCert = highestQC
	x.highestTimeoutCert = highestTC
	var qcRound, tcRound types.Round
	if highestQC != nil && highestQC.ProposedBlockInfo != nil {
		qcRound = highestQC.ProposedBlockInfo.Round
	}
	if highestTC != nil {
		tcRound = highestTC.Round
	}
	x.syncQCRound.Store(uint64(qcRound))
	x.syncTCRound.Store(uint64(tcRound))
}

func (x *XDPoS_v2) HygieneVotePoolFaker() {
	x.hygieneVotePool()
}

func (x *XDPoS_v2) GetVotePoolKeyListFaker() []string {
	return x.votePool.PoolObjKeysList()
}

func (x *XDPoS_v2) HygieneTimeoutPoolFaker() {
	x.hygieneTimeoutPool()
}

func (x *XDPoS_v2) GetTimeoutPoolKeyListFaker() []string {
	return x.timeoutPool.PoolObjKeysList()
}

// Fake the signer address, the signing function is incompatible
func (x *XDPoS_v2) AuthorizeFaker(signer common.Address) {
	x.signLock.Lock()
	defer x.signLock.Unlock()

	x.signer = signer
}

func (x *XDPoS_v2) GetForensicsFaker() *Forensics {
	return x.ForensicsProcessor
}

// WARN: This function is designed for testing purpose only!
func (x *XDPoS_v2) GetTCEpochInfoFaker(chain consensus.ChainReader, timeoutRound types.Round) (*types.EpochSwitchInfo, error) {
	return x.getTCEpochInfo(chain, timeoutRound)
}

// WARN: This function is designed for testing purpose only!
func (x *XDPoS_v2) OnVotePoolThresholdReachedFaker(chain consensus.ChainReader, pooledVotes map[common.Hash]utils.PoolObj, currentVoteMsg utils.PoolObj, proposedBlockHeader *types.Header) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	return x.onVotePoolThresholdReached(chain, pooledVotes, currentVoteMsg, proposedBlockHeader)
}

// WARN: This function is designed for testing purpose only!
func (x *XDPoS_v2) OnTimeoutPoolThresholdReachedFaker(chain consensus.ChainReader, pooledTimeouts map[common.Hash]utils.PoolObj, currentTimeoutMsg utils.PoolObj, gapNumber uint64) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	return x.onTimeoutPoolThresholdReached(chain, pooledTimeouts, currentTimeoutMsg, gapNumber)
}

// ConflictsWithCommittedBlockFaker runs the committed-ancestry check of processQC on its own,
// for tests only.
func (x *XDPoS_v2) ConflictsWithCommittedBlockFaker(chain consensus.ChainReader, qc *types.QuorumCert, header *types.Header) bool {
	x.lock.Lock()
	defer x.lock.Unlock()
	return x.conflictsWithCommittedBlock(chain, qc, header)
}

// TimeoutRoundsFaker returns the rounds the timeout worker was last reset with, for tests only.
func (x *XDPoS_v2) TimeoutRoundsFaker() (currentRound, highestRound types.Round) {
	return x.timeoutWorker.LastReset()
}
