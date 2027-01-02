package engine_v2_tests

import (
	"crypto/ecdsa"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// TestVerifyTimeoutMessageRejectsNonGapNumber checks that a timeout naming a
// block that is not a gap block is refused before any snapshot lookup, as a
// vote is: a peer can pick any such number in Bfter.Timeout's window, and
// each would cost a header and snapshot read and an Error log.
func TestVerifyTimeoutMessageRejectsNonGapNumber(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Block 451 exists, so only the gap check stops it short of loadSnapshot.
	const notGap = 451
	timeoutMsg := &types.Timeout{
		Round:     types.Round(1),
		GapNumber: notGap,
		Signature: SignHashByPK(acc1Key, types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(1), GapNumber: notGap}).Bytes()),
	}
	verified, err := engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
	assert.False(t, verified)
	assert.NoError(t, err, "disqualified, not a snapshot failure")

	// The gap block itself still verifies.
	timeoutMsg = &types.Timeout{
		Round:     types.Round(1),
		GapNumber: 450,
		Signature: SignHashByPK(acc1Key, types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(1), GapNumber: 450}).Bytes()),
	}
	verified, err = engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
	assert.NoError(t, err)
	assert.True(t, verified)
}

// TestVerifyMessagesReportUnrecoverableSignature checks that a vote or timeout
// whose signature recovers no key fails verification with
// ErrUnrecoverableSignature, the error the eth handler disconnects for.
func TestVerifyMessagesReportUnrecoverableSignature(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	garbage := make(types.Signature, 65)

	vote := &types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Hash: currentBlock.Hash(), Round: types.Round(5), Number: big.NewInt(905)},
		Signature:         garbage,
		GapNumber:         450,
	}
	verified, err := engineV2.VerifyVoteMessage(blockchain, vote)
	assert.False(t, verified)
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature)

	timeoutMsg := &types.Timeout{Round: types.Round(5), GapNumber: 450, Signature: garbage}
	verified, err = engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
	assert.False(t, verified)
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature)
}

// newerSyncInfo returns a syncInfo whose QC, for block, is newer than any the
// engine holds, so VerifySyncInfoMessage gets past its freshness check.
func newerSyncInfo(block common.Hash, number int64, qcSigs, tcSigs int) *types.SyncInfo {
	return &types.SyncInfo{
		HighestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Hash: block, Round: types.Round(100), Number: big.NewInt(number)},
			Signatures:        make([]types.Signature, qcSigs),
			GapNumber:         450,
		},
		HighestTimeoutCert: &types.TimeoutCert{Signatures: make([]types.Signature, tcSigs)},
	}
}

func garbageSigs(sigs []types.Signature) {
	for i := range sigs {
		sigs[i] = make(types.Signature, 65)
	}
}

// relayCap is certSignatureCap for any round of config: twice the largest of
// MaxMasternodesV2, common.MaxMasternodes and every V2 config's
// MaxMasternodes.
func relayCap(config *params.ChainConfig) int {
	limit := max(config.XDPoS.MaxMasternodesV2, common.MaxMasternodes)
	for _, cfg := range config.XDPoS.V2.AllConfigs {
		limit = max(limit, cfg.MaxMasternodes)
	}
	return 2 * limit
}

// TestVerifySyncInfoRefusesOversizedCertificates checks that a syncInfo whose
// QC or TC carries more than twice the masternode limit in signatures is
// refused before any recovery, since each signature costs a public key
// recovery.
func TestVerifySyncInfoRefusesOversizedCertificates(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	limit := relayCap(blockchain.Config())

	// The QC names a block the node has, so only the cap stops it short of
	// recovering the (unrecoverable) signatures.
	syncInfo := newerSyncInfo(currentBlock.Hash(), 905, limit+1, 0)
	garbageSigs(syncInfo.HighestQuorumCert.Signatures)
	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfo)
	assert.False(t, verified)
	assert.NoError(t, err, "refused before recovery")

	syncInfo = newerSyncInfo(currentBlock.Hash(), 905, 0, limit+1)
	syncInfo.HighestTimeoutCert.Round = types.Round(100)
	garbageSigs(syncInfo.HighestTimeoutCert.Signatures)
	verified, err = engineV2.VerifySyncInfoMessage(blockchain, syncInfo)
	assert.False(t, verified)
	assert.NoError(t, err, "TC refused before recovery")
}

// TestVerifySyncInfoRefusesUnknownQCBlock checks that a QC for a block the
// node does not have is refused quietly: a peer can name any hash, and the
// epoch lookup would fail with an Error log for each.
func TestVerifySyncInfoRefusesUnknownQCBlock(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	syncInfo := newerSyncInfo(common.Hash{0xde, 0xad}, 905, 1, 0)
	garbageSigs(syncInfo.HighestQuorumCert.Signatures)
	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfo)
	assert.False(t, verified)
	assert.NoError(t, err)
}

// TestVerifySyncInfoReportsUnrecoverableQCSignature checks that a QC carrying
// a signature no key recovers from fails with ErrUnrecoverableSignature, the
// error the eth handler disconnects for. Every node verifies a syncInfo before
// relaying it, so an honest peer never forwards one.
func TestVerifySyncInfoReportsUnrecoverableQCSignature(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	syncInfo := newerSyncInfo(currentBlock.Hash(), 905, 3, 0)
	garbageSigs(syncInfo.HighestQuorumCert.Signatures)
	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfo)
	assert.False(t, verified)
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature)
}

// TestVerifyTimeoutMessageRefusesFutureGap checks that a timeout naming a gap
// block above the head is refused without the snapshot lookup, which logged
// an Error for each such message.
func TestVerifyTimeoutMessageRefusesFutureGap(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	const future = 1350 // a gap block, above the head
	timeoutMsg := &types.Timeout{
		Round:     types.Round(1),
		GapNumber: future,
		Signature: SignHashByPK(acc1Key, types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(1), GapNumber: future}).Bytes()),
	}
	verified, err := engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
	assert.False(t, verified)
	assert.NoError(t, err)
}

// TestBlockWithQCOverRelayCapImports checks that certSignatureCap is a relay
// rule only: a syncInfo whose QC carries more signatures than the cap is not
// relayed, but a block carrying the same QC still imports, since verifyQC
// accepts duplicate signatures and every node must agree on the block.
func TestBlockWithQCOverRelayCapImports(t *testing.T) {
	t.Parallel()
	config := params.TestXDPoSMockChainConfig
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, config, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	limit := relayCap(config)
	// Each masternode signs once, and acc1 signs again until the QC is past
	// the cap.
	keys := []*ecdsa.PrivateKey{acc1Key, acc2Key, acc3Key, voterKey}
	for len(keys) < limit+1 {
		keys = append(keys, acc1Key)
	}
	block := CreateBlock(blockchain, blockchain.Config(), currentBlock, 906, 6, "0x111000000000000000000000000000000123", signer, signFn, nil, keys, "")

	var extra types.ExtraFields_v2
	assert.NoError(t, utils.DecodeBytesExtraFields(block.Extra(), &extra))
	qc := extra.QuorumCert
	assert.Greater(t, len(qc.Signatures), limit)

	syncInfo := &types.SyncInfo{HighestQuorumCert: qc, HighestTimeoutCert: &types.TimeoutCert{}}
	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfo)
	assert.False(t, verified, "not relayed over the cap")
	assert.NoError(t, err)

	// InsertBlock does not verify the header, so check it here: verifyQC on a
	// block header must not apply the relay cap.
	assert.NoError(t, blockchain.Engine().VerifyHeader(blockchain, block.Header(), true), "the header, QC included, still verifies")
	assert.NoError(t, blockchain.InsertBlock(block), "the block still imports")
	assert.Equal(t, block.Hash(), blockchain.CurrentBlock().Hash())
}
