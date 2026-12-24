package engine_v2_tests

import (
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/accounts/abi/bind/backends"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/internal/testshort"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// messageTimeout bounds how long the engine may stay silent before a test calls
// it a dropped broadcast. It leaves room for several 1s and 2s countdown periods.
const messageTimeout = 10 * time.Second

func TestCountdownTimeoutToSendTimeoutMessage(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 901, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	timeoutMsg := <-engineV2.BroadcastCh
	poolSize := engineV2.GetTimeoutPoolSizeFaker(timeoutMsg.(*types.Timeout))
	assert.Equal(t, poolSize, 1)
	assert.NotNil(t, timeoutMsg)
	assert.Equal(t, uint64(450), timeoutMsg.(*types.Timeout).GapNumber)
	assert.Equal(t, types.Round(1), timeoutMsg.(*types.Timeout).Round)
}

func TestCountdownTimeoutNotToSendTimeoutMessageIfNotInMasternodeList(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 901, params.TestXDPoSMockChainConfig, nil)

	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	differentSigner, differentSignFn, err := backends.SimulateWalletAddressAndSignFn()
	assert.Nil(t, err)
	// Let's change the address
	engineV2.Authorize(differentSigner, differentSignFn)

	// Drop what the fixture and the re-authorize left behind; a timeout from the
	// new round is the one this case must not see.
	drainBroadcast(engineV2.BroadcastCh)

	engineV2.SetNewRoundFaker(blockchain, 1, true)

	select {
	case <-engineV2.BroadcastCh:
		t.Fatalf("Not suppose to receive timeout msg")
	case <-time.After(2 * time.Second): // Countdown period is 1s, wait for two periods
	}
}

func TestSyncInfoAfterReachTimeoutSyncThreadhold(t *testing.T) {
	// Not parallel: it counts messages over consecutive countdown periods.
	testshort.Skip(t)
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 901, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, 1, true)

	// Because messages are sending async and on random order, so use this way to test
	var timeoutCounter, syncInfoCounter int
	for i := 0; i < 3; i++ {
		obj := <-engineV2.BroadcastCh
		switch v := obj.(type) {
		case *types.Timeout:
			timeoutCounter++
		case *types.SyncInfo:
			syncInfoCounter++
		default:
			log.Error("Unknown message type received", "value", v)
		}
	}
	assert.Equal(t, 2, timeoutCounter)
	assert.Equal(t, 1, syncInfoCounter)

	t.Log("waiting for another consecutive period")
	// another consecutive period
	for i := 0; i < 3; i++ {
		obj := <-engineV2.BroadcastCh
		switch v := obj.(type) {
		case *types.Timeout:
			timeoutCounter++
		case *types.SyncInfo:
			syncInfoCounter++
		default:
			log.Error("Unknown message type received", "value", v)
		}
	}
	assert.Equal(t, 4, timeoutCounter)
	assert.Equal(t, 2, syncInfoCounter)
}

func TestTimeoutPeriodAndThreadholdConfigChange(t *testing.T) {
	// Not parallel: it counts messages over consecutive countdown periods.
	testshort.Skip(t)
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 1799, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	// engineV2.SetNewRoundFaker(blockchain, 1, true)

	// The split between timeout and syncInfo depends on where the parameter
	// update below lands inside a period, so only the count is asserted: the
	// engine emits one message per period, and a silent period fails the read.
	var timeoutCounter, syncInfoCounter int
	readMessage := func(purpose string) {
		select {
		case obj := <-engineV2.BroadcastCh:
			switch v := obj.(type) {
			case *types.Timeout:
				timeoutCounter++
			case *types.SyncInfo:
				syncInfoCounter++
			default:
				t.Fatalf("%s: unknown message type received: %T", purpose, v)
			}
		case <-time.After(messageTimeout):
			t.Fatalf("%s: no message in %v (timeout=%d syncinfo=%d)", purpose, messageTimeout, timeoutCounter, syncInfoCounter)
		}
	}

	// Three messages from the periods before the parameter update.
	for i := 0; i < 3; i++ {
		readMessage("before the parameter update")
	}
	assert.GreaterOrEqual(t, timeoutCounter, 2)
	assert.GreaterOrEqual(t, syncInfoCounter, 1)

	// Create another block to trigger update parameters
	blockNum := 1800
	blockCoinBase := "0x111000000000000000000000000000000123"
	currentBlock = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, blockNum, 900, blockCoinBase, signer, signFn, nil, nil, "")
	currentBlockHeader := currentBlock.Header()
	currentBlockHeader.Time = uint64(time.Now().Unix())
	err := blockchain.InsertBlock(currentBlock)
	assert.Nil(t, err)

	engineV2.UpdateParams(currentBlockHeader) // it will be triggered automatically on the real code by other process

	// The update must repoint the engine at the round-900 config; the engine
	// keeps its own copy, so read it from the engine.
	afterUpdate := engineV2.GetCurrentConfigFaker()
	assert.Equal(t, uint64(900), afterUpdate.SwitchRound, "UpdateParams must switch to the round-900 config")
	assert.Equal(t, 4, afterUpdate.TimeoutSyncThreshold)
	assert.Equal(t, 2, afterUpdate.TimeoutPeriod)

	t.Log("waiting for another consecutive period")
	// Five more messages; readMessage fails if a period goes quiet.
	t1 := time.Now()
	for i := 0; i < 5; i++ {
		readMessage("after the parameter update")
	}
	t2 := time.Now()
	timediff := t2.Sub(t1).Seconds()

	assert.Less(t, timediff, float64(20))
}

// Timeout handler
func TestTimeoutMessageHandlerSuccessfullyGenerateTCandSyncInfoAfterReachingThreshold(t *testing.T) {
	t.Parallel()
	// testshort.Skip(t)
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	timeoutSigningHash := types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(5),
		GapNumber: 450,
	})

	sigSigner, err := signFn(accounts.Account{Address: signer}, timeoutSigningHash.Bytes())
	assert.Nil(t, err)
	sigAcc1 := SignHashByPK(acc1Key, timeoutSigningHash.Bytes())
	sigAcc2 := SignHashByPK(acc2Key, timeoutSigningHash.Bytes())
	sigAcc3 := SignHashByPK(acc3Key, timeoutSigningHash.Bytes())

	// TimeoutHandler bypasses VerifyTimeoutMessage, so the signer field is set
	// manually here to mirror what the BFT entry path would set.
	timeoutMsg := &types.Timeout{Round: types.Round(5), Signature: sigSigner, GapNumber: 450}
	timeoutMsg.SetSigner(signer)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)
	currentRound, _, _, _, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(5), currentRound)

	timeoutMsg = &types.Timeout{Round: types.Round(5), Signature: sigAcc1, GapNumber: 450}
	timeoutMsg.SetSigner(acc1Addr)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)

	timeoutMsg = &types.Timeout{Round: types.Round(5), Signature: sigAcc2, GapNumber: 450}
	timeoutMsg.SetSigner(acc2Addr)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)
	currentRound, _, _, _, _, _ = engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(5), currentRound)

	// Send a timeout with different gap number, it shall not trigger timeout pool hook
	otherGapHash := types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(5),
		GapNumber: 1350,
	})
	sigOtherGap := SignHashByPK(acc3Key, otherGapHash.Bytes())
	timeoutMsg = &types.Timeout{Round: types.Round(5), Signature: sigOtherGap, GapNumber: 1350}
	timeoutMsg.SetSigner(acc3Addr)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)
	currentRound, _, _, _, _, _ = engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(5), currentRound)

	// Create a timeout message that should trigger timeout pool hook
	timeoutMsg = &types.Timeout{Round: types.Round(5), Signature: sigAcc3, GapNumber: 450}
	timeoutMsg.SetSigner(acc3Addr)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.Nil(t, err)

	syncInfoMsg := <-engineV2.BroadcastCh

	currentRound, _, _, _, _, _ = engineV2.GetPropertiesFaker()

	assert.NotNil(t, syncInfoMsg)

	// Shouldn't have QC, however, we did not inilise it, hence will show default empty value
	qc := syncInfoMsg.(*types.SyncInfo).HighestQuorumCert
	assert.Equal(t, types.Round(0), qc.ProposedBlockInfo.Round)

	tc := syncInfoMsg.(*types.SyncInfo).HighestTimeoutCert
	assert.NotNil(t, tc)
	assert.Equal(t, tc.Round, types.Round(5))
	assert.Equal(t, uint64(450), tc.GapNumber)
	// The signatures shall not include the different-gap signature
	expectedSigs := []types.Signature{sigSigner, sigAcc1, sigAcc2, sigAcc3}
	assert.ElementsMatch(t, tc.Signatures, expectedSigs)
	assert.Equal(t, types.Round(6), currentRound)
}

func TestThrowErrorIfTimeoutMsgRoundNotEqualToCurrentRound(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 11, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Set round to 3
	engineV2.SetNewRoundFaker(blockchain, types.Round(3), false)
	timeoutMsg := &types.Timeout{
		Round:     types.Round(2),
		Signature: []byte{1},
	}

	err := engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.NotNil(t, err)
	// Timeout msg round > currentRound
	assert.Equal(t, "timeout message round number: 2 does not match currentRound: 3", err.Error())

	// Set round to 1
	engineV2.SetNewRoundFaker(blockchain, types.Round(1), false)
	err = engineV2.TimeoutHandler(blockchain, timeoutMsg)
	assert.NotNil(t, err)
	// Timeout msg round < currentRound
	assert.Equal(t, "timeout message round number: 2 does not match currentRound: 1", err.Error())
}

func TestShouldVerifyTimeoutMessageForFirstV2Block(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 901, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	signedHash, err := signFn(accounts.Account{Address: signer}, types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(1),
		GapNumber: 450,
	}).Bytes())
	assert.Nil(t, err)
	timeoutMsg := &types.Timeout{
		Round:     types.Round(1),
		GapNumber: 450,
		Signature: signedHash,
	}

	verified, err := engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
	assert.Equal(t, timeoutMsg.GetSigner(), signer)
	assert.Nil(t, err)
	assert.True(t, verified)

	signedHash, err = signFn(accounts.Account{Address: signer}, types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(2),
		GapNumber: 450,
	}).Bytes())
	assert.Nil(t, err)
	timeoutMsg = &types.Timeout{
		Round:     types.Round(2),
		GapNumber: 450,
		Signature: signedHash,
	}

	verified, err = engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
	assert.Equal(t, timeoutMsg.GetSigner(), signer)
	assert.Nil(t, err)
	assert.True(t, verified)
}

func TestShouldVerifyTimeoutMessage(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 2251, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	signedHash := SignHashByPK(acc1Key, types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(5000),
		GapNumber: 2250,
	}).Bytes())
	timeoutMsg := &types.Timeout{
		Round:     types.Round(5000),
		GapNumber: 2250,
		Signature: signedHash,
	}

	verified, err := engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
	assert.Nil(t, err)
	assert.True(t, verified)
}

func TestTimeoutPoolKeyGoodHygiene(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Set round to 5
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	// Inject the first timeout with round 5

	signedHash, _ := signFn(accounts.Account{Address: signer}, types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(5),
		GapNumber: 450,
	}).Bytes())
	timeoutMsg := &types.Timeout{
		Round:     types.Round(5),
		GapNumber: 450,
		Signature: signedHash,
	}
	engineV2.TimeoutHandler(blockchain, timeoutMsg)

	// Inject a second timeout with round 16
	signedHash, _ = signFn(accounts.Account{Address: signer}, types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(16),
		GapNumber: 450,
	}).Bytes())
	timeoutMsg = &types.Timeout{
		Round:     types.Round(16),
		GapNumber: 450,
		Signature: signedHash,
	}
	// Set round to 16
	engineV2.SetNewRoundFaker(blockchain, types.Round(16), false)
	engineV2.TimeoutHandler(blockchain, timeoutMsg)

	// Inject a third timeout with round 17
	signedHash, _ = signFn(accounts.Account{Address: signer}, types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     types.Round(17),
		GapNumber: 450,
	}).Bytes())
	timeoutMsg = &types.Timeout{
		Round:     types.Round(17),
		GapNumber: 450,
		Signature: signedHash,
	}
	// Set round to 16
	engineV2.SetNewRoundFaker(blockchain, types.Round(17), false)
	engineV2.TimeoutHandler(blockchain, timeoutMsg)

	// The hygiene pass is synchronous, so the pool is already clean.
	engineV2.HygieneTimeoutPoolFaker()
	keyList := engineV2.GetTimeoutPoolKeyListFaker()

	assert.Equal(t, 2, len(keyList))
	for _, k := range keyList {
		keyedRound, err := strconv.ParseInt(strings.Split(k, ":")[0], 10, 64)
		assert.Nil(t, err)
		if keyedRound < 25-10 {
			assert.Fail(t, "Did not clean up the timeout pool")
		}
	}
}

func TestGetTCEpochInfo(t *testing.T) {
	t.Parallel()
	// First epoch, round 1, switch block 901
	// Second epoch, round 901, block 1800
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 1805, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Test invalid round zero
	epochInfo, err := engineV2.GetTCEpochInfoFaker(blockchain, types.Round(0))
	assert.NotNil(t, err)
	assert.Nil(t, epochInfo)

	// Test first round
	epochInfo, err = engineV2.GetTCEpochInfoFaker(blockchain, types.Round(1))
	assert.Nil(t, err)
	assert.NotNil(t, epochInfo)
	assert.Equal(t, big.NewInt(901), epochInfo.EpochSwitchBlockInfo.Number)
	assert.Equal(t, types.Round(1), epochInfo.EpochSwitchBlockInfo.Round)
	assert.True(t, len(epochInfo.Masternodes) > 0, "should have masternodes")

	// Test one round before epochSwitch
	epochInfo, err = engineV2.GetTCEpochInfoFaker(blockchain, types.Round(899))
	assert.Nil(t, err)
	assert.NotNil(t, epochInfo)
	assert.Equal(t, big.NewInt(901), epochInfo.EpochSwitchBlockInfo.Number)
	assert.Equal(t, types.Round(1), epochInfo.EpochSwitchBlockInfo.Round)
	assert.True(t, len(epochInfo.Masternodes) > 0, "should have masternodes")

	// Test round exactly on epochSwitch
	epochInfo, err = engineV2.GetTCEpochInfoFaker(blockchain, types.Round(900))
	assert.Nil(t, err)
	assert.NotNil(t, epochInfo)
	assert.Equal(t, big.NewInt(1800), epochInfo.EpochSwitchBlockInfo.Number)
	assert.Equal(t, types.Round(900), epochInfo.EpochSwitchBlockInfo.Round)
	assert.True(t, len(epochInfo.Masternodes) > 0, "should have masternodes")

	// Test round in second epoch
	epochInfo, err = engineV2.GetTCEpochInfoFaker(blockchain, types.Round(903))
	assert.Nil(t, err)
	assert.NotNil(t, epochInfo)
	assert.Equal(t, big.NewInt(1800), epochInfo.EpochSwitchBlockInfo.Number)
	assert.Equal(t, types.Round(900), epochInfo.EpochSwitchBlockInfo.Round)
	assert.True(t, len(epochInfo.Masternodes) > 0, "should have masternodes")

	// Test after few timeout rounds
	epochInfo, err = engineV2.GetTCEpochInfoFaker(blockchain, types.Round(920))
	assert.Nil(t, err)
	assert.NotNil(t, epochInfo)
	assert.Equal(t, big.NewInt(1800), epochInfo.EpochSwitchBlockInfo.Number)
	assert.Equal(t, types.Round(900), epochInfo.EpochSwitchBlockInfo.Round)
	assert.True(t, len(epochInfo.Masternodes) > 0, "should have masternodes")

	// Test far away round
	epochInfo, err = engineV2.GetTCEpochInfoFaker(blockchain, types.Round(10000))
	assert.Nil(t, err)
	assert.NotNil(t, epochInfo)
	assert.Equal(t, big.NewInt(1800), epochInfo.EpochSwitchBlockInfo.Number)
	assert.Equal(t, types.Round(900), epochInfo.EpochSwitchBlockInfo.Round)
	assert.True(t, len(epochInfo.Masternodes) > 0, "should have masternodes")
}

// pooledTimeoutsBy counts the timeouts in the pool signed by addr.
func pooledTimeoutsBy(timeouts map[string]map[common.Hash]utils.PoolObj, addr common.Address) int {
	count := 0
	for _, byHash := range timeouts {
		for _, obj := range byHash {
			if obj.GetSigner() == addr {
				count++
			}
		}
	}
	return count
}

// TestTimeoutHandlerRejectsSignatureVariantsAndAcceptsResend checks that
// re-signed copies of one timeout are rejected, while a resend of the identical
// timeout, as the countdown does every period in a stuck round, is still
// accepted. Unlike the SyncInfo countdown tests, it runs in -short mode.
func TestTimeoutHandlerRejectsSignatureVariantsAndAcceptsResend(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, types.Round(6), false)

	timeoutSigningHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(6), GapNumber: 450}).Bytes()
	newTimeout := func(sig []byte) *types.Timeout {
		timeoutMsg := &types.Timeout{Round: types.Round(6), GapNumber: 450, Signature: sig}
		verified, err := engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
		assert.Nil(t, err)
		assert.True(t, verified)
		assert.Equal(t, acc1Addr, timeoutMsg.GetSigner())
		return timeoutMsg
	}

	// The same signed timeout twice: both accepted, stored once.
	signed := SignHashByPK(acc1Key, timeoutSigningHash)
	assert.Nil(t, engineV2.TimeoutHandler(blockchain, newTimeout(signed)))
	assert.Nil(t, engineV2.TimeoutHandler(blockchain, newTimeout(signed)), "resend of the identical timeout must be accepted")
	assert.Equal(t, 1, pooledTimeoutsBy(engineV2.ReceivedTimeouts(), acc1Addr))

	// Re-signed copies: rejected, not stored.
	for i := 0; i < 50; i++ {
		err := engineV2.TimeoutHandler(blockchain, newTimeout(signVariant(t, acc1Key, timeoutSigningHash)))
		assert.True(t, errors.Is(err, utils.ErrDuplicatePoolSigner), "copy %d: %v", i, err)
	}
	assert.Equal(t, 1, pooledTimeoutsBy(engineV2.ReceivedTimeouts(), acc1Addr))

	// The node's own countdown in a stuck round: every period resends its
	// timeout and must not fail, or the SyncInfo after TimeoutSyncThreshold
	// timeouts is never sent.
	for i := 0; i < 3; i++ {
		assert.Nil(t, engineV2.OnCountdownTimeout(time.Now(), blockchain), "countdown %d", i)
	}
	assert.Equal(t, 1, pooledTimeoutsBy(engineV2.ReceivedTimeouts(), signer))
	assert.Equal(t, types.Round(6), engineV2.GetCurrentRoundFaker())
}

// TestTimeoutForNextRoundIsBufferedAndPooledOnNewRound covers a node one round
// behind: a verified timeout for currentRound+1 is held, once per signer, and
// moved into the timeout pool when the node reaches that round. Before, it was
// dropped, and its hash was already known, so the node never pooled it later.
func TestTimeoutForNextRoundIsBufferedAndPooledOnNewRound(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	verified := func(round types.Round, sig []byte) *types.Timeout {
		timeoutMsg := &types.Timeout{Round: round, GapNumber: 450, Signature: sig}
		ok, err := engineV2.VerifyTimeoutMessage(blockchain, timeoutMsg)
		assert.Nil(t, err)
		assert.True(t, ok)
		return timeoutMsg
	}
	nextHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(6), GapNumber: 450}).Bytes()

	// Round 6 at round 5: held, not pooled yet.
	acc1Next := SignHashByPK(acc1Key, nextHash)
	assert.Nil(t, engineV2.TimeoutHandler(blockchain, verified(6, acc1Next)))
	assert.Nil(t, engineV2.TimeoutHandler(blockchain, verified(6, SignHashByPK(acc2Key, nextHash))))
	assert.Equal(t, 0, pooledTimeoutsBy(engineV2.ReceivedTimeouts(), acc1Addr))
	assert.Equal(t, 0, pooledTimeoutsBy(engineV2.ReceivedTimeouts(), acc2Addr))

	// The identical timeout again is accepted; a re-signed copy is not.
	assert.Nil(t, engineV2.TimeoutHandler(blockchain, verified(6, acc1Next)))
	for i := 0; i < 10; i++ {
		err := engineV2.TimeoutHandler(blockchain, verified(6, signVariant(t, acc1Key, nextHash)))
		assert.True(t, errors.Is(err, utils.ErrDuplicatePoolSigner), "copy %d: %v", i, err)
	}

	// The same signer for another gap number has its own slot, as in the
	// timeout pool: a node whose head crosses an epoch boundary within a round
	// signs the round again for the new gap. A re-signed copy is still refused.
	otherGapHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(6), GapNumber: 1350}).Bytes()
	otherGap := func(sig []byte) *types.Timeout {
		timeoutMsg := &types.Timeout{Round: types.Round(6), GapNumber: 1350, Signature: sig}
		timeoutMsg.SetSigner(acc1Addr) // no snapshot at 1350 on this chain to verify against
		return timeoutMsg
	}
	acc1OtherGap := SignHashByPK(acc1Key, otherGapHash)
	assert.Nil(t, engineV2.TimeoutHandler(blockchain, otherGap(acc1OtherGap)))
	assert.Nil(t, engineV2.TimeoutHandler(blockchain, otherGap(acc1OtherGap)))
	err := engineV2.TimeoutHandler(blockchain, otherGap(signVariant(t, acc1Key, otherGapHash)))
	assert.True(t, errors.Is(err, utils.ErrDuplicatePoolSigner), "%v", err)

	// Two rounds ahead is still rejected.
	farHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(7), GapNumber: 450}).Bytes()
	var roundErr *utils.ErrIncomingMessageRoundNotEqualCurrentRound
	assert.ErrorAs(t, engineV2.TimeoutHandler(blockchain, verified(7, SignHashByPK(acc3Key, farHash))), &roundErr)

	// Form the round-5 TC: the node moves to round 6 and pools what it held.
	curHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(5), GapNumber: 450}).Bytes()
	sigSigner, err := signFn(accounts.Account{Address: signer}, curHash)
	assert.Nil(t, err)
	for _, tc := range []struct {
		addr common.Address
		sig  []byte
	}{
		{signer, sigSigner},
		{acc1Addr, SignHashByPK(acc1Key, curHash)},
		{acc2Addr, SignHashByPK(acc2Key, curHash)},
		{acc3Addr, SignHashByPK(acc3Key, curHash)},
	} {
		timeoutMsg := &types.Timeout{Round: types.Round(5), Signature: tc.sig, GapNumber: 450}
		timeoutMsg.SetSigner(tc.addr)
		assert.Nil(t, engineV2.TimeoutHandler(blockchain, timeoutMsg))
	}
	assert.Equal(t, types.Round(6), engineV2.GetCurrentRoundFaker())

	pooled := engineV2.ReceivedTimeouts()
	assert.Equal(t, 2, pooledTimeoutsBy(pooled, acc1Addr), "one per gap number")
	assert.Equal(t, 1, pooledTimeoutsBy(pooled, acc2Addr))
	assert.Equal(t, 0, pooledTimeoutsBy(pooled, acc3Addr), "round-7 timeout must not be held")
	assert.Equal(t, 2, len(pooled["6:450"]))
	assert.Equal(t, 1, len(pooled["6:1350"]))
	for _, obj := range pooled["6:450"] {
		assert.Equal(t, types.Round(6), obj.(*types.Timeout).Round)
	}

	// Once pooled, the round-6 slot is taken: a re-signed copy is still refused.
	err = engineV2.TimeoutHandler(blockchain, verified(6, signVariant(t, acc1Key, nextHash)))
	assert.True(t, errors.Is(err, utils.ErrDuplicatePoolSigner), "%v", err)
}

// TestSendTimeoutPoolsUnderSigningKey checks that the node's own timeout is
// pooled under the address of the key that signed it.
func TestSendTimeoutPoolsUnderSigningKey(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, types.Round(6), false)

	assert.Nil(t, engineV2.OnCountdownTimeout(time.Now(), blockchain))
	pooled := engineV2.ReceivedTimeouts()["6:450"]
	assert.Equal(t, 1, len(pooled))
	for _, obj := range pooled {
		timeoutMsg := obj.(*types.Timeout)
		assert.Equal(t, signer, timeoutMsg.GetSigner())
		hash := types.TimeoutSigHash(&types.TimeoutForSign{Round: timeoutMsg.Round, GapNumber: timeoutMsg.GapNumber})
		pub, err := crypto.SigToPub(hash.Bytes(), timeoutMsg.Signature)
		assert.Nil(t, err)
		assert.Equal(t, signer, crypto.PubkeyToAddress(*pub))
	}
}

// TestReplayedTimeoutsFormTCWithoutCountdown checks that timeouts held for the
// next round produce its TC as soon as the node reaches that round, when they
// already reach the threshold. Before, the node waited for the next timeout it
// handled, at worst its own countdown a whole timeout period later.
func TestReplayedTimeoutsFormTCWithoutCountdown(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	// Take the engine off the masternode list, so its countdown sends nothing.
	// The fixture's timer is already running, and a callback it fired could
	// otherwise take the lock in round 6 and form the TC from its own timeout,
	// passing this test without checkReplayedTimeouts. allowedToSend reads the
	// signer when the callback runs, so this also covers a pending callback.
	outsiderKey, err := crypto.GenerateKey()
	assert.Nil(t, err)
	engineV2.Authorize(crypto.PubkeyToAddress(outsiderKey.PublicKey), func(accounts.Account, []byte) ([]byte, error) {
		return nil, errors.New("countdown must not sign in this test")
	})
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	type signed struct {
		addr common.Address
		sign func([]byte) []byte
	}
	signers := []signed{
		{signer, func(h []byte) []byte {
			sig, err := signFn(accounts.Account{Address: signer}, h)
			assert.Nil(t, err)
			return sig
		}},
		{acc1Addr, func(h []byte) []byte { return SignHashByPK(acc1Key, h) }},
		{acc2Addr, func(h []byte) []byte { return SignHashByPK(acc2Key, h) }},
		{acc3Addr, func(h []byte) []byte { return SignHashByPK(acc3Key, h) }},
	}
	send := func(round types.Round) {
		hash := types.TimeoutSigHash(&types.TimeoutForSign{Round: round, GapNumber: 450}).Bytes()
		for _, s := range signers {
			timeoutMsg := &types.Timeout{Round: round, Signature: s.sign(hash), GapNumber: 450}
			timeoutMsg.SetSigner(s.addr)
			assert.Nil(t, engineV2.TimeoutHandler(blockchain, timeoutMsg))
		}
	}

	// At round 5, a threshold of round-6 timeouts is held, not pooled.
	send(6)
	assert.Equal(t, types.Round(5), engineV2.GetCurrentRoundFaker())

	// The round-5 TC moves the node to round 6; the held timeouts then give
	// the round-6 TC. With the countdown silenced, only checkReplayedTimeouts
	// can produce it.
	start := time.Now()
	send(5)
	assert.Eventually(t, func() bool {
		return engineV2.GetCurrentRoundFaker() == types.Round(7)
	}, 500*time.Millisecond, 5*time.Millisecond, "round-6 TC from replayed timeouts")
	_, _, _, highestTC, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(6), highestTC.Round)
	assert.Len(t, highestTC.Signatures, 4)
	t.Logf("round 7 reached %v after the round-5 TC", time.Since(start))
}
