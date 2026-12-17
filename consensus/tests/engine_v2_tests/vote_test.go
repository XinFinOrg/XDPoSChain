package engine_v2_tests

import (
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/accounts/abi/bind/backends"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// VoteHandler
func TestVoteMessageHandlerSuccessfullyGeneratedAndProcessQCForFistV2Round(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 901, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(1),
		Number: big.NewInt(901),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash := types.VoteSigHash(voteForSign)

	// Set round to 1
	engineV2.SetNewRoundFaker(blockchain, types.Round(1), false)
	// Create three vote messages which will not reach vote pool threshold
	signedHash, err := signFn(accounts.Account{Address: signer}, voteSigningHash.Bytes())
	assert.Nil(t, err)
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ := engineV2.GetPropertiesFaker()
	// initialised with nil and 0 round
	assert.Nil(t, lockQuorumCert)
	assert.Equal(t, types.Round(0), highestQuorumCert.ProposedBlockInfo.Round)
	assert.Equal(t, types.Round(1), currentRound)

	signedHash = SignHashByPK(acc1Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)

	signedHash = SignHashByPK(acc2Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ = engineV2.GetPropertiesFaker()
	// Still using the initlised value because we did not yet go to the next round
	assert.Nil(t, lockQuorumCert)
	assert.Equal(t, types.Round(0), highestQuorumCert.ProposedBlockInfo.Round)

	assert.Equal(t, types.Round(1), currentRound)

	// Create a vote message that should trigger vote pool hook and increment the round to 6
	signedHash = SignHashByPK(acc3Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ = engineV2.GetPropertiesFaker()
	// The lockQC shall be the parent's QC round number
	assert.Equal(t, types.Round(0), lockQuorumCert.ProposedBlockInfo.Round)
	// The highestQC proposedBlockInfo shall be the same as the one from its votes
	assert.Equal(t, highestQuorumCert.ProposedBlockInfo, voteMsg.ProposedBlockInfo)
	// Check round has now changed from 1 to 2
	assert.Equal(t, types.Round(2), currentRound)
}

func TestVoteMessageHandlerSuccessfullyGeneratedAndProcessQC(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(5),
		Number: big.NewInt(905),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash := types.VoteSigHash(voteForSign)

	// Set round to 5
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	// Create three vote messages which will not reach vote pool threshold
	signedHash, err := signFn(accounts.Account{Address: signer}, voteSigningHash.Bytes())
	assert.Nil(t, err)
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ := engineV2.GetPropertiesFaker()
	// initialised with nil and 0 round
	assert.Nil(t, lockQuorumCert)
	assert.Equal(t, types.Round(0), highestQuorumCert.ProposedBlockInfo.Round)
	assert.Equal(t, types.Round(5), currentRound)
	signedHash = SignHashByPK(acc1Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)

	signedHash = SignHashByPK(acc2Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ = engineV2.GetPropertiesFaker()
	// Still using the initlised value because we did not yet go to the next round
	assert.Nil(t, lockQuorumCert)
	assert.Equal(t, types.Round(0), highestQuorumCert.ProposedBlockInfo.Round)

	assert.Equal(t, types.Round(5), currentRound)

	// Create another vote which is signed by someone not from the master node list

	randomSigner, randomSignFn, err := backends.SimulateWalletAddressAndSignFn()
	assert.Nil(t, err)
	randomlySignedHash, err := randomSignFn(accounts.Account{Address: randomSigner}, voteSigningHash.Bytes())
	assert.Nil(t, err)
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         randomlySignedHash,
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)

	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ = engineV2.GetPropertiesFaker()
	// Still using the initlised value because we did not yet go to the next round
	assert.Nil(t, lockQuorumCert)
	assert.Equal(t, types.Round(0), highestQuorumCert.ProposedBlockInfo.Round)
	assert.Equal(t, types.Round(5), currentRound)

	// Create a vote message that should trigger vote pool hook and increment the round to 6
	signedHash = SignHashByPK(acc3Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, lockQuorumCert, highestQuorumCert, _, _, highestCommitBlock := engineV2.GetPropertiesFaker()
	// The lockQC shall be the parent's QC round number
	assert.Equal(t, types.Round(4), lockQuorumCert.ProposedBlockInfo.Round)
	// The highestQC proposedBlockInfo shall be the same as the one from its votes
	assert.Equal(t, highestQuorumCert.ProposedBlockInfo, voteMsg.ProposedBlockInfo)
	// Check round has now changed from 5 to 6
	assert.Equal(t, types.Round(6), currentRound)
	// Should trigger ProcessQC and trying to commit from blockNum of 16's grandgrandparent which is blockNum 903 with round 3
	assert.Equal(t, types.Round(3), highestCommitBlock.Round)
	assert.Equal(t, big.NewInt(903), highestCommitBlock.Number)
}

func TestThrowErrorIfVoteMsgRoundIsMoreThanOneRoundAwayFromCurrentRound(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(6),
		Number: big.NewInt(999),
	}

	// Set round to 7
	engineV2.SetNewRoundFaker(blockchain, types.Round(7), false)
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         []byte{1},
		GapNumber:         450,
	}

	// voteRound > currentRound
	err := engineV2.VoteHandler(blockchain, voteMsg)
	assert.NotNil(t, err)
	assert.Equal(t, "vote message round number: 6 is too far away from currentRound: 7", err.Error())

	// Set round to 5, it's 1 round away, should not trigger failure
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)

	engineV2.SetNewRoundFaker(blockchain, types.Round(4), false)
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.NotNil(t, err)
	assert.Equal(t, "vote message round number: 6 is too far away from currentRound: 4", err.Error())
}

func TestProcessVoteMsgThenTimeoutMsg(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Set round to 5
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	// Start with vote messages
	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(5),
		Number: big.NewInt(905),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash := types.VoteSigHash(voteForSign)

	// Create three vote message which will not reach vote pool threshold
	signedHash, err := signFn(accounts.Account{Address: signer}, voteSigningHash.Bytes())
	assert.Nil(t, err)
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)

	signedHash = SignHashByPK(acc1Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ := engineV2.GetPropertiesFaker()
	// initialised with nil and 0 round
	assert.Nil(t, lockQuorumCert)
	assert.Equal(t, types.Round(0), highestQuorumCert.ProposedBlockInfo.Round)

	assert.Equal(t, types.Round(5), currentRound)
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(acc2Key, voteSigningHash.Bytes()),
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, _, _, _, _, _ = engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(5), currentRound)

	// Create a vote message that should trigger vote pool hook
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(acc3Key, voteSigningHash.Bytes()),
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	// Check round has now changed from 5 to 6
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ = engineV2.GetPropertiesFaker()
	// The lockQC shall be the parent's QC round number
	assert.Equal(t, types.Round(4), lockQuorumCert.ProposedBlockInfo.Round)
	// The highestQC proposedBlockInfo shall be the same as the one from its votes
	assert.Equal(t, highestQuorumCert.ProposedBlockInfo, voteMsg.ProposedBlockInfo)

	assert.Equal(t, types.Round(6), currentRound)

	// We shall have highestQuorumCert in engine now, let's do timeout msg to see if we can broadcast SyncInfo which contains both highestQuorumCert and HighestTimeoutCert

	// First, all incoming old timeout msg shall not be processed
	timeoutMsg := &types.Timeout{
		Round:     types.Round(5),
		Signature: []byte{1},
	}

	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.NotNil(t, err)
	assert.Equal(t, "timeout message round number: 5 does not match currentRound: 6", err.Error())

	// Ok, let's do the timeout msg which is on the same round as the current round by creating two timeout message which will not reach timeout pool threshold
	timeoutSigningHash := types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(6),
		GapNumber: 450,
	})
	sigSigner, err := signFn(accounts.Account{Address: signer}, timeoutSigningHash.Bytes())
	assert.Nil(t, err)
	sigAcc1 := SignHashByPK(acc1Key, timeoutSigningHash.Bytes())
	sigAcc2 := SignHashByPK(acc2Key, timeoutSigningHash.Bytes())
	sigAcc3 := SignHashByPK(acc3Key, timeoutSigningHash.Bytes())

	// TimeoutHandler bypasses VerifyTimeoutMessage, so the signer field is set
	// manually here to mirror what the BFT entry path would set.
	timeoutMsg = &types.Timeout{Round: types.Round(6), Signature: sigSigner, GapNumber: 450}
	timeoutMsg.SetSigner(signer)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)
	currentRound, _, _, _, _, _ = engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(6), currentRound)

	timeoutMsg = &types.Timeout{Round: types.Round(6), Signature: sigAcc1, GapNumber: 450}
	timeoutMsg.SetSigner(acc1Addr)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)

	timeoutMsg = &types.Timeout{Round: types.Round(6), Signature: sigAcc2, GapNumber: 450}
	timeoutMsg.SetSigner(acc2Addr)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)
	currentRound, _, _, _, _, _ = engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(6), currentRound)

	// Create a timeout message that should trigger timeout pool hook
	timeoutMsg = &types.Timeout{Round: types.Round(6), Signature: sigAcc3, GapNumber: 450}
	timeoutMsg.SetSigner(acc3Addr)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)

	syncInfoMsg := <-engineV2.BroadcastCh
	assert.NotNil(t, syncInfoMsg)

	// Should have HighestQuorumCert from previous round votes
	qc := syncInfoMsg.(*types.SyncInfo).HighestQuorumCert
	assert.NotNil(t, qc)
	assert.Equal(t, types.Round(5), qc.ProposedBlockInfo.Round)

	tc := syncInfoMsg.(*types.SyncInfo).HighestTimeoutCert
	assert.NotNil(t, tc)
	assert.Equal(t, types.Round(6), tc.Round)
	signatures := []types.Signature{sigSigner, sigAcc1, sigAcc2, sigAcc3}
	assert.ElementsMatch(t, tc.Signatures, signatures)
	// Round shall be +1 now
	currentRound, _, _, _, _, _ = engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(7), currentRound)
}

func TestVoteMessageShallNotThrowErrorIfBlockNotYetExist(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Create a new block but don't inject it into the chain yet
	blockNum := 906
	blockCoinBase := fmt.Sprintf("0x111000000000000000000000000000000%03d", blockNum)
	block := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, blockNum, 6, blockCoinBase, signer, signFn, nil, nil, "")

	blockInfo := &types.BlockInfo{
		Hash:   block.Header().Hash(),
		Round:  types.Round(6),
		Number: big.NewInt(906),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash := types.VoteSigHash(voteForSign)

	// Set round to 6
	engineV2.SetNewRoundFaker(blockchain, types.Round(6), false)
	// Create two vote messages which will not reach vote pool threshold
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(acc1Key, voteSigningHash.Bytes()),
		GapNumber:         450,
	}

	err := engineV2.VoteHandler(blockchain, voteMsg)
	assert.Contains(t, err.Error(), "proposed block is not found")

	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(acc2Key, voteSigningHash.Bytes()),
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Contains(t, err.Error(), "proposed block is not found")

	// Create a vote message that should trigger vote pool hook, but it shall not produce any QC yet
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(acc3Key, voteSigningHash.Bytes()),
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Contains(t, err.Error(), "proposed block is not found")
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ := engineV2.GetPropertiesFaker()
	// Still using the initlised value because we did not yet go to the next round
	assert.Nil(t, lockQuorumCert)
	assert.Equal(t, types.Round(0), highestQuorumCert.ProposedBlockInfo.Round)

	assert.Equal(t, types.Round(6), currentRound)

	// Now, inject the block into the chain
	err = blockchain.InsertBlock(block)
	assert.Nil(t, err)

	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(voterKey, voteSigningHash.Bytes()),
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)

	currentRound, lockQuorumCert, highestQuorumCert, _, _, highestCommitBlock := engineV2.GetPropertiesFaker()
	// The lockQC shall be the parent's QC round number
	assert.Equal(t, types.Round(5), lockQuorumCert.ProposedBlockInfo.Round)
	// The highestQC proposedBlockInfo shall be the same as the one from its votes
	assert.Equal(t, highestQuorumCert.ProposedBlockInfo, voteMsg.ProposedBlockInfo)
	assert.Equal(t, types.Round(7), currentRound)
	// Should trigger ProcessQC and trying to commit from blockNum of 16's grandgrandparent which is blockNum 904 with round 4
	assert.Equal(t, types.Round(4), highestCommitBlock.Round)
	assert.Equal(t, big.NewInt(904), highestCommitBlock.Number)
}

func TestProcessVoteMsgFailIfVerifyBlockInfoFail(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Set round to 5
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	// Start with vote messages
	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.ParentHash(),
		Round:  types.Round(5),
		Number: big.NewInt(905),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash := types.VoteSigHash(voteForSign)
	// Create three vote message which will not reach vote pool threshold
	signedHash := SignHashByPK(acc1Key, voteSigningHash.Bytes())
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}

	err := engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, lockQuorumCert, highestQuorumCert, _, _, _ := engineV2.GetPropertiesFaker()
	// initialised with nil and 0 round
	assert.Nil(t, lockQuorumCert)
	assert.Equal(t, types.Round(0), highestQuorumCert.ProposedBlockInfo.Round)

	assert.Equal(t, types.Round(5), currentRound)
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(acc2Key, voteSigningHash.Bytes()),
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(acc3Key, voteSigningHash.Bytes()),
		GapNumber:         450,
	}
	err = engineV2.VoteHandler(blockchain, voteMsg)
	assert.Nil(t, err)
	currentRound, _, _, _, _, _ = engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(5), currentRound)

	// Create a vote message that should trigger vote pool hook
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         SignHashByPK(voterKey, voteSigningHash.Bytes()),
		GapNumber:         450,
	}

	err = engineV2.VoteHandler(blockchain, voteMsg)
	expectedError := fmt.Errorf("[VerifyBlockInfo] chain header number does not match for the received blockInfo at hash: %v", blockInfo.Hash.Hex())
	assert.Equal(t, expectedError, err)
}

func TestVerifyVoteMsg(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 915, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(14),
		Number: big.NewInt(915),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}

	// Valid message but disqualified as the round does not match
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         []byte{1},
		GapNumber:         450,
	}
	engineV2.SetNewRoundFaker(blockchain, types.Round(15), false)
	verified, err := engineV2.VerifyVoteMessage(blockchain, voteMsg)
	assert.False(t, verified)
	assert.Nil(t, err)

	// Invalid vote message with wrong signature
	engineV2.SetNewRoundFaker(blockchain, types.Round(14), false)
	verified, err = engineV2.VerifyVoteMessage(blockchain, voteMsg)
	assert.False(t, verified)
	// The format check runs before either crypto.Ecrecover backend, so the
	// error is the same in every build.
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature)

	// Valid vote message from a master node
	signHash, _ := signFn(accounts.Account{Address: signer}, types.VoteSigHash(voteForSign).Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signHash,
		GapNumber:         450,
	}

	verified, err = engineV2.VerifyVoteMessage(blockchain, voteMsg)
	assert.Equal(t, voteMsg.GetSigner(), signer)
	assert.True(t, verified)
	assert.Nil(t, err)
}

// TestVoteMsgFutureGap checks that a vote naming a gap block above the head is
// refused before the snapshot lookup: no error, and no Error log from
// getSnapshot for a gap any peer can name.
func TestVoteMsgFutureGap(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 915, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(14),
		Number: big.NewInt(915),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}

	signHash, _ := signFn(accounts.Account{Address: signer}, types.VoteSigHash(voteForSign).Bytes())
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signHash,
		GapNumber:         1350, // a gap block above the head
	}
	engineV2.SetNewRoundFaker(blockchain, types.Round(14), false)
	verified, err := engineV2.VerifyVoteMessage(blockchain, voteMsg)
	assert.False(t, verified)
	assert.Nil(t, err)
}

// TestVoteMsgMissingSnapshot checks that a vote whose gap block is in reach of
// the head, but has no snapshot, fails with the snapshot error.
func TestVoteMsgMissingSnapshot(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 1365, params.TestXDPoSMockChainConfig, nil)

	const gap = 1350
	rawdb.DeleteXdposSnapshot(blockchain.ChainDb(), blockchain.GetHeaderByNumber(gap).Hash())
	// A fresh engine, so no snapshot is cached in memory either.
	engineV2, err := engine_v2.NewFaker(blockchain.Config(), blockchain.ChainDb(), make(chan int, 1), make(chan types.Round, 1))
	if err != nil {
		t.Fatal(err)
	}

	extra, _ := engineV2.GetRoundNumber(currentBlock.Header())
	blockInfo := &types.BlockInfo{Hash: currentBlock.Hash(), Round: extra, Number: currentBlock.Number()}
	voteForSign := &types.VoteForSign{ProposedBlockInfo: blockInfo, GapNumber: gap}
	signHash, _ := signFn(accounts.Account{Address: signer}, types.VoteSigHash(voteForSign).Bytes())
	voteMsg := &types.Vote{ProposedBlockInfo: blockInfo, Signature: signHash, GapNumber: gap}

	engineV2.SetNewRoundFaker(blockchain, extra, false)
	verified, err := engineV2.VerifyVoteMessage(blockchain, voteMsg)
	assert.False(t, verified)
	assert.ErrorIs(t, err, consensus.ErrGapSnapshotUnavailable)
}

func TestVoteMessageHandlerWrongGapNumber(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(5),
		Number: big.NewInt(905),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash := types.VoteSigHash(voteForSign)

	// Set round to 5
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	// Create two vote messages which will not reach vote pool threshold
	signedHash, _ := signFn(accounts.Account{Address: signer}, voteSigningHash.Bytes())
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	engineV2.VoteHandler(blockchain, voteMsg)
	signedHash = SignHashByPK(acc1Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	engineV2.VoteHandler(blockchain, voteMsg)

	// Create a vote message that has wrong gap number
	voteForSign = &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         451,
	}
	voteSigningHash = types.VoteSigHash(voteForSign)
	signedHash = SignHashByPK(acc3Key, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         451,
	}

	err := engineV2.VoteHandler(blockchain, voteMsg)
	// Shall not even trigger the vote threashold as vote pool key also contains the gapNumber
	assert.Nil(t, err)
}

func TestVotePoolKeepGoodHygiene(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	blockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(5),
		Number: big.NewInt(905),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash := types.VoteSigHash(voteForSign)

	// Set round to 5
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	// Create two vote messages which will not reach vote pool threshold
	signedHash, _ := signFn(accounts.Account{Address: signer}, voteSigningHash.Bytes())
	voteMsg := &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	engineV2.VoteHandler(blockchain, voteMsg)

	// Inject a second vote with round 16
	blockInfo = &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(16),
		Number: big.NewInt(906),
	}
	voteForSign = &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash = types.VoteSigHash(voteForSign)

	// Set round to 16
	engineV2.SetNewRoundFaker(blockchain, types.Round(16), false)
	// Create two vote messages which will not reach vote pool threshold
	signedHash, _ = signFn(accounts.Account{Address: signer}, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	engineV2.VoteHandler(blockchain, voteMsg)

	// Inject a second vote with round 25, which is less than 10 rounds difference to the last vote round
	blockInfo = &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  types.Round(25),
		Number: big.NewInt(907),
	}
	voteForSign = &types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         450,
	}
	voteSigningHash = types.VoteSigHash(voteForSign)

	// Set round to 25
	engineV2.SetNewRoundFaker(blockchain, types.Round(25), false)
	// Create two vote messages which will not reach vote pool threshold
	signedHash, _ = signFn(accounts.Account{Address: signer}, voteSigningHash.Bytes())
	voteMsg = &types.Vote{
		ProposedBlockInfo: blockInfo,
		Signature:         signedHash,
		GapNumber:         450,
	}
	engineV2.VoteHandler(blockchain, voteMsg)

	// The hygiene pass is synchronous, so the pool is already clean.
	engineV2.HygieneVotePoolFaker()
	keyList := engineV2.GetVotePoolKeyListFaker()

	assert.Equal(t, 2, len(keyList))
	for _, k := range keyList {
		keyedRound, err := strconv.ParseInt(strings.Split(k, ":")[0], 10, 64)
		assert.Nil(t, err)
		if keyedRound < 25-10 {
			assert.Fail(t, "Did not clean up the vote pool")
		}
	}
}

func TestVotePoolKeepsOneVotePerSignerPerRound(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 915, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, types.Round(14), false)

	const n = 100
	rejected := 0
	for i := 0; i < n; i++ {
		blockInfo := &types.BlockInfo{
			Hash:   common.BigToHash(big.NewInt(int64(i + 1))),
			Round:  types.Round(14),
			Number: big.NewInt(915),
		}
		signedHash, err := signFn(accounts.Account{Address: signer}, types.VoteSigHash(&types.VoteForSign{
			ProposedBlockInfo: blockInfo,
			GapNumber:         450,
		}).Bytes())
		assert.Nil(t, err)
		voteMsg := &types.Vote{ProposedBlockInfo: blockInfo, Signature: signedHash, GapNumber: 450}

		verified, err := engineV2.VerifyVoteMessage(blockchain, voteMsg)
		assert.Nil(t, err)
		assert.True(t, verified)

		err = engineV2.VoteHandler(blockchain, voteMsg)
		if errors.Is(err, utils.ErrDuplicatePoolSigner) {
			rejected++
		}
	}

	assert.Equal(t, 1, len(engineV2.ReceivedVotes()), "one signer must hold one pool key per round")
	assert.Equal(t, n-1, rejected)
}

// TestVoteHandlerRejectsSignatureVariants checks, through the engine, that one
// masternode cannot grow the vote pool by re-signing the same vote with fresh
// nonces. Every copy is a distinct valid signature that passes
// VerifyVoteMessage, but only the first is pooled, and the honest votes still
// form the QC.
func TestVoteHandlerRejectsSignatureVariants(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	blockInfo := &types.BlockInfo{Hash: currentBlock.Hash(), Round: types.Round(5), Number: big.NewInt(905)}
	voteSigningHash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: blockInfo, GapNumber: 450}).Bytes()

	const n = 200
	seen := make(map[string]struct{}, n)
	var first *types.Vote
	for i := 0; i < n; i++ {
		voteMsg := &types.Vote{ProposedBlockInfo: blockInfo, Signature: signVariant(t, acc1Key, voteSigningHash), GapNumber: 450}
		seen[string(voteMsg.Signature)] = struct{}{}

		verified, err := engineV2.VerifyVoteMessage(blockchain, voteMsg)
		assert.Nil(t, err)
		assert.True(t, verified)
		assert.Equal(t, acc1Addr, voteMsg.GetSigner())

		err = engineV2.VoteHandler(blockchain, voteMsg)
		if i == 0 {
			assert.Nil(t, err)
			first = voteMsg
		} else {
			assert.ErrorIs(t, err, utils.ErrDuplicatePoolSigner, "copy %d", i)
		}
	}
	assert.Len(t, seen, n, "variants must be distinct signatures")
	assert.Equal(t, 1, engineV2.GetVotePoolSizeFaker(first))
	assert.Equal(t, types.Round(5), engineV2.GetCurrentRoundFaker())

	// Three honest votes join the one pooled copy and reach the threshold.
	ownSig, err := signFn(accounts.Account{Address: signer}, voteSigningHash)
	assert.Nil(t, err)
	for _, sig := range [][]byte{ownSig, SignHashByPK(acc2Key, voteSigningHash), SignHashByPK(acc3Key, voteSigningHash)} {
		voteMsg := &types.Vote{ProposedBlockInfo: blockInfo, Signature: sig, GapNumber: 450}
		verified, err := engineV2.VerifyVoteMessage(blockchain, voteMsg)
		assert.Nil(t, err)
		assert.True(t, verified)
		assert.Nil(t, engineV2.VoteHandler(blockchain, voteMsg))
	}
	assert.Equal(t, types.Round(6), engineV2.GetCurrentRoundFaker(), "QC must form from the honest votes")
}

// TestQCUsesAdmittedSignersOnly checks the QC built without verifying the pool
// again. Votes admitted through VerifyVoteMessage carry their recovered signer
// and go into the QC as they are; a vote pooled without a signer whose
// signature does not recover is left out. Every QC signature must still
// recover to a distinct masternode.
func TestQCUsesAdmittedSignersOnly(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	blockInfo := &types.BlockInfo{Hash: currentBlock.Hash(), Round: types.Round(5), Number: big.NewInt(905)}
	voteSigningHash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: blockInfo, GapNumber: 450})

	// Pooled without a signer, as the node's own vote is, but unrecoverable.
	garbage := &types.Vote{ProposedBlockInfo: blockInfo, Signature: make([]byte, 65), GapNumber: 450}
	assert.Nil(t, engineV2.VoteHandler(blockchain, garbage))

	ownSig, err := signFn(accounts.Account{Address: signer}, voteSigningHash.Bytes())
	assert.Nil(t, err)
	sigs := [][]byte{
		SignHashByPK(acc1Key, voteSigningHash.Bytes()),
		SignHashByPK(acc2Key, voteSigningHash.Bytes()),
		ownSig, // 4 pooled: threshold reached, but only 3 usable signatures
		SignHashByPK(acc3Key, voteSigningHash.Bytes()),
	}
	for i, sig := range sigs {
		voteMsg := &types.Vote{ProposedBlockInfo: blockInfo, Signature: sig, GapNumber: 450}
		verified, err := engineV2.VerifyVoteMessage(blockchain, voteMsg)
		assert.Nil(t, err)
		assert.True(t, verified)
		assert.Nil(t, engineV2.VoteHandler(blockchain, voteMsg))
		if i < len(sigs)-1 {
			assert.Equal(t, types.Round(5), engineV2.GetCurrentRoundFaker(), "no QC from %d usable votes", i+1)
		}
	}
	assert.Equal(t, types.Round(6), engineV2.GetCurrentRoundFaker(), "QC must form from the four admitted votes")

	_, _, highestQC, _, _, _ := engineV2.GetPropertiesFaker()
	assert.Len(t, highestQC.Signatures, 4)
	want := map[common.Address]bool{signer: true, acc1Addr: true, acc2Addr: true, acc3Addr: true}
	got := map[common.Address]bool{}
	for _, sig := range highestQC.Signatures {
		pub, err := crypto.Ecrecover(voteSigningHash.Bytes(), sig)
		assert.Nil(t, err)
		var addr common.Address
		copy(addr[:], crypto.Keccak256(pub[1:])[12:])
		assert.True(t, want[addr], "QC signature from %s", addr.Hex())
		got[addr] = true
	}
	assert.Len(t, got, 4, "QC signatures from distinct masternodes")
}
