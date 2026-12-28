package engine_v2

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"golang.org/x/sync/errgroup"
)

func (x *XDPoS_v2) timeoutHandler(blockChainReader consensus.ChainReader, timeout *types.Timeout) error {
	// checkRoundNumber
	if timeout.Round == x.currentRound+1 && timeout.GetSigner() != (common.Address{}) {
		return x.bufferFutureTimeout(timeout)
	}
	if timeout.Round != x.currentRound {
		return &utils.ErrIncomingMessageRoundNotEqualCurrentRound{
			Type:          "timeout",
			IncomingRound: timeout.Round,
			CurrentRound:  x.currentRound,
		}
	}
	// Collect timeout, generate TC. One signer occupies one slot for this
	// round, so signature variants cannot grow the pool.
	numberOfTimeoutsInPool, pooledTimeouts, added := x.timeoutPool.Add(timeout)
	if !added {
		log.Debug("[timeoutHandler] duplicate signer, timeout not pooled", "signer", timeout.GetSigner().Hex(), "round", timeout.Round, "gapNumber", timeout.GapNumber)
		return utils.ErrDuplicatePoolSigner
	}
	log.Debug("[timeoutHandler] collect timeout", "number", numberOfTimeoutsInPool)

	return x.checkTimeoutThreshold(blockChainReader, numberOfTimeoutsInPool, pooledTimeouts, timeout)
}

// checkTimeoutThreshold generates the TC for timeout's round and gap number
// when pooledTimeouts, the pool entries under timeout's pool key, reach the
// certificate threshold. The caller holds x.lock.
func (x *XDPoS_v2) checkTimeoutThreshold(blockChainReader consensus.ChainReader, numberOfTimeoutsInPool int, pooledTimeouts map[common.Hash]utils.PoolObj, timeout *types.Timeout) error {
	// Read the head once: a head change between two reads makes
	// getEpochSwitchInfo reject the header for not matching the hash.
	currentHeader := blockChainReader.CurrentHeader()
	epochInfo, err := x.getEpochSwitchInfo(blockChainReader, []*types.Header{currentHeader}, currentHeader.Hash())
	if err != nil {
		log.Error("[timeoutHandler] Error when getting epoch switch Info", "error", err)
		return fmt.Errorf("fail on timeoutHandler due to failure in getting epoch switch info, %s", err)
	}

	// Threshold reached
	certThreshold := x.config.V2.Config(uint64(timeout.Round)).CertThreshold
	isThresholdReached := float64(numberOfTimeoutsInPool) >= float64(epochInfo.MasternodesLen)*certThreshold
	if isThresholdReached {
		log.Info(fmt.Sprintf("Timeout pool threashold reached: %v, number of items in the pool: %v", isThresholdReached, numberOfTimeoutsInPool))
		err := x.onTimeoutPoolThresholdReached(blockChainReader, pooledTimeouts, timeout, timeout.GapNumber)
		if err != nil {
			return err
		}
	}
	return nil
}

// futureTimeoutKey is a slot in futureTimeouts: one per pool key (round and
// gap number) and signer, as the timeout pool admits.
type futureTimeoutKey struct {
	poolKey string
	signer  common.Address
}

// bufferFutureTimeout keeps a verified timeout for currentRound+1 until this
// node reaches that round. A node one round behind would otherwise drop it,
// and the hash is already marked known, so a resend would not get it into
// the pool once the node catches up. Relay is decided apart, by RelayTimeout.
//
// A signer gets one slot per gap number, as in the timeout pool: a node whose
// head crosses an epoch boundary within a round signs that round for a new gap.
// It returns nil when the timeout is stored, or is the one already stored in
// its slot. A different timeout for a slot already held returns
// ErrDuplicatePoolSigner. The caller holds x.lock.
func (x *XDPoS_v2) bufferFutureTimeout(timeout *types.Timeout) error {
	if x.futureTimeouts == nil || x.futureTimeoutRound != timeout.Round {
		x.futureTimeouts = make(map[futureTimeoutKey]*types.Timeout)
		x.futureTimeoutRound = timeout.Round
	}
	signer := timeout.GetSigner()
	key := futureTimeoutKey{poolKey: timeout.PoolKey(), signer: signer}
	if held, ok := x.futureTimeouts[key]; ok {
		if held.Hash() == timeout.Hash() {
			return nil
		}
		log.Debug("[bufferFutureTimeout] duplicate signer, timeout not buffered", "signer", signer.Hex(), "round", timeout.Round, "gapNumber", timeout.GapNumber)
		return utils.ErrDuplicatePoolSigner
	}
	x.futureTimeouts[key] = timeout
	log.Debug("[bufferFutureTimeout] buffered timeout for the next round", "signer", signer.Hex(), "round", timeout.Round, "currentRound", x.currentRound, "buffered", len(x.futureTimeouts))
	return nil
}

// replayFutureTimeouts moves the timeouts buffered for round into the timeout
// pool and empties the buffer. Timeouts for any other round are dropped. The
// caller holds x.lock.
//
// The threshold is checked by checkReplayedTimeouts once the caller releases
// the lock, not here: setNewRound often runs inside processTC, and generating
// a TC from here would re-enter it. Without that check the node would wait
// for the next timeout it handles, at worst its own countdown a whole timeout
// period after the round started.
func (x *XDPoS_v2) replayFutureTimeouts(blockChainReader consensus.ChainReader, round types.Round) {
	buffered, bufferedRound := x.futureTimeouts, x.futureTimeoutRound
	x.futureTimeouts = nil
	if len(buffered) == 0 || bufferedRound != round {
		return
	}
	for _, timeout := range buffered {
		x.timeoutPool.Add(timeout)
	}
	log.Debug("[replayFutureTimeouts] pooled timeouts buffered for this round", "round", round, "count", len(buffered))
	go x.checkReplayedTimeouts(blockChainReader, round)
}

// checkReplayedTimeouts generates the TC for round from the pool if the
// replayed timeouts reach the threshold. It takes x.lock, so it runs once the
// round change that replayed them has finished, and does nothing if the node
// has left round by then.
func (x *XDPoS_v2) checkReplayedTimeouts(blockChainReader consensus.ChainReader, round types.Round) {
	x.lock.Lock()
	defer x.lock.Unlock()
	for _, pooled := range x.timeoutPool.Get() {
		if x.currentRound != round {
			return
		}
		var sample *types.Timeout
		for _, obj := range pooled {
			sample = obj.(*types.Timeout)
			break
		}
		if sample == nil || sample.Round != round {
			continue
		}
		if err := x.checkTimeoutThreshold(blockChainReader, len(pooled), pooled, sample); err != nil {
			log.Warn("[checkReplayedTimeouts] threshold check on replayed timeouts failed", "round", round, "gapNumber", sample.GapNumber, "error", err)
		}
	}
}

/*
Function that will be called by timeoutPool when it reached threshold.
In the engine v2, we will need to:
 1. Genrate TC
 2. processTC()
 3. generateSyncInfo()
*/
func (x *XDPoS_v2) onTimeoutPoolThresholdReached(blockChainReader consensus.ChainReader, pooledTimeouts map[common.Hash]utils.PoolObj, currentTimeoutMsg utils.PoolObj, gapNumber uint64) error {
	timeoutRound := currentTimeoutMsg.(*types.Timeout).Round

	epochInfo, err := x.getTCEpochInfo(blockChainReader, timeoutRound)
	if err != nil {
		log.Error("[onTimeoutPoolThresholdReached] Fail to get epochInfo", "tcRound", timeoutRound, "tcGapNumber", gapNumber, "error", err)
		return err
	}

	// One signature per masternode, taken from the signer recovered when each
	// timeout was admitted: the pool is not verified again on every insert.
	validSignatures, _, duplicates := pooledSignatures(pooledTimeouts, epochInfo.Masternodes)
	if len(duplicates) > 0 {
		log.Warn("[onTimeoutPoolThresholdReached] duplicate signers in timeout pool, dropping duplicates", "duplicates", duplicates)
	}

	certThreshold := x.config.V2.Config(uint64(timeoutRound)).CertThreshold
	if float64(len(validSignatures)) < float64(epochInfo.MasternodesLen)*certThreshold {
		log.Warn("[onTimeoutPoolThresholdReached] Not enough valid signatures to generate TC", "numValid", len(validSignatures), "numTimeouts", len(pooledTimeouts), "certThreshold", float64(epochInfo.MasternodesLen)*certThreshold)
		return nil
	}

	timeoutCert := &types.TimeoutCert{
		Round:      timeoutRound,
		Signatures: validSignatures,
		GapNumber:  gapNumber,
	}
	err = x.processTC(blockChainReader, timeoutCert)
	if err != nil {
		log.Error("[onTimeoutPoolThresholdReached] Fail to process TC", "TcRound", timeoutCert.Round, "NumberOfTcSig", len(timeoutCert.Signatures), "GapNumber", gapNumber, "Error", err)
		return err
	}
	// Generate and broadcast syncInfo
	syncInfo := x.getSyncInfo()
	x.broadcastToBftChannel(syncInfo)

	log.Info("[onTimeoutPoolThresholdReached] process TC successfully", "TcRound", timeoutCert.Round, "NumberOfTcSig", len(timeoutCert.Signatures))
	return nil
}

func (x *XDPoS_v2) getTCEpochInfo(chain consensus.ChainReader, timeoutRound types.Round) (*types.EpochSwitchInfo, error) {
	currentHeader := chain.CurrentHeader()
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{currentHeader}, currentHeader.Hash())
	if err != nil {
		log.Error("[getTCEpochInfo] Error when getting epoch switch info", "error", err)
		return nil, fmt.Errorf("fail on getTCEpochInfo due to failure in getting epoch switch info, %s", err)
	}

	epochRound := epochSwitchInfo.EpochSwitchBlockInfo.Round
	tempTCEpoch := x.config.V2.SwitchEpoch + uint64(epochRound)/x.config.Epoch

	epochBlockInfo := &types.BlockInfo{
		Hash:   epochSwitchInfo.EpochSwitchBlockInfo.Hash,
		Round:  epochRound,
		Number: epochSwitchInfo.EpochSwitchBlockInfo.Number,
	}
	log.Debug("[getTCEpochInfo] Init epochInfo", "number", epochBlockInfo.Number, "round", epochRound, "tcRound", timeoutRound, "tcEpoch", tempTCEpoch)
	for epochBlockInfo.Round > timeoutRound && tempTCEpoch > 0 {
		tempTCEpoch--
		epochBlockInfo, err = x.GetBlockByEpochNumber(chain, tempTCEpoch)
		if err != nil {
			log.Error("[getTCEpochInfo] Error when getting epoch block info by tc round", "error", err)
			return nil, fmt.Errorf("fail on getTCEpochInfo due to failure in getting epoch block info tc round, %s", err)
		}
		log.Debug("[getTCEpochInfo] Loop to get right epochInfo", "number", epochBlockInfo.Number, "round", epochBlockInfo.Round, "tcRound", timeoutRound, "tcEpoch", tempTCEpoch)
	}
	tcEpoch := tempTCEpoch
	log.Debug("[getTCEpochInfo] Final TC epochInfo", "number", epochBlockInfo.Number, "round", epochBlockInfo.Round, "tcRound", timeoutRound, "tcEpoch", tcEpoch)

	epochInfo, err := x.getEpochSwitchInfo(chain, nil, epochBlockInfo.Hash)
	if err != nil {
		log.Error("[getTCEpochInfo] Error when getting epoch switch info", "error", err)
		return nil, fmt.Errorf("fail on getTCEpochInfo due to failure in getting epoch switch info, %s", err)
	}
	return epochInfo, nil
}

// Round 0 with no signatures is the bootstrap TC installed by New(), not a real
// certificate: a TC only comes into existence once a round has timed out.
// Since TC lives in memory, when a node restarts, it's initialized as a blank.
// Rejecting the blank would discard the whole syncInfo which could contain useful QC.
func isBlankTC(timeoutCert *types.TimeoutCert) bool {
	return timeoutCert != nil && timeoutCert.Round == types.Round(0) && len(timeoutCert.Signatures) == 0
}

// errGapNumberOutOfWindow marks a TC gap that is not a gap block within reach
// of the head. Callers drop the certificate, not the QC.
var errGapNumberOutOfWindow = errors.New("timeout certificate gap number out of window")

// errTCRoundOutOfWindow marks a TC whose round is far behind the node's current
// round (more than 3 epochs back). Callers drop the certificate, not the QC.
var errTCRoundOutOfWindow = errors.New("timeout certificate round out of window")

// isTCOutOfWindow reports a TC rejected by the gap or round window gate before
// snapshot or epoch-history lookups.
func isTCOutOfWindow(err error) bool {
	return errors.Is(err, errGapNumberOutOfWindow) || errors.Is(err, errTCRoundOutOfWindow)
}

// isLocalTCFailure reports a TC failure caused by this node's own chain or
// database. verifyTC must keep wrapping these with %w, or callers drop the QC
// along with the certificate.
func isLocalTCFailure(err error) bool {
	return errors.Is(err, consensus.ErrMissingCanonicalGapHeader) ||
		errors.Is(err, consensus.ErrGapSnapshotUnavailable)
}

// tcRoundInWindow bounds a peer-supplied TC round before verifyTC walks
// historical epochs in getTCEpochInfo. A TC more than Epoch*3 rounds behind
// max(relayRound, headRound) cannot advance the node's round and matches the
// 3-epoch reach of gapNumberInWindow.
func (x *XDPoS_v2) tcRoundInWindow(chain consensus.ChainReader, round types.Round) bool {
	if x.config == nil || x.config.Epoch == 0 || x.config.Epoch > math.MaxUint64/3 {
		return true
	}
	refRound := types.Round(x.relayRound.Load())
	if x.config.V2 != nil && x.config.V2.SwitchBlock != nil {
		if header := chain.CurrentHeader(); header != nil && header.Number != nil {
			if headRound, err := x.GetRoundNumber(header); err == nil && headRound > refRound {
				refRound = headRound
			}
		}
	}
	window := types.Round(x.config.Epoch * 3)
	if refRound <= window {
		return true
	}
	return round >= refRound-window
}

// gapNumberInWindow bounds a peer-supplied gap before verifyTC,
// VerifyVoteMessage or VerifyTimeoutMessage resolves a snapshot for it: zero
// or a gap block of this schedule, at or below the head and at most epoch*3
// below it. It is stricter than the window Bfter.Vote and Bfter.Timeout apply,
// which also admits a gap up to epoch*3 above the head: a gap above the head
// has no canonical header, and that snapshot miss is not the drop sentinel.
// Without a head only the schedule judgement runs.
func (x *XDPoS_v2) gapNumberInWindow(chain consensus.ChainReader, gap uint64) bool {
	if _, ok := x.config.GapTrigger(); !ok {
		return true
	}
	if gap != 0 && !x.config.IsGapBlock(gap) {
		return false
	}
	header := chain.CurrentHeader()
	if header == nil || header.Number == nil || !header.Number.IsUint64() {
		return true
	}
	head := header.Number.Uint64()
	if gap > head {
		return false
	}
	return head-gap <= x.config.Epoch*3
}

func (x *XDPoS_v2) verifyTC(chain consensus.ChainReader, timeoutCert *types.TimeoutCert) error {
	/*
		1. Get epoch master node list by gapNumber
		2. Check number of signatures > threshold, as well as it's format. (Same as verifyQC)
		2. Verify signer signature: (List of signatures)
					- Use ecRecover to get the public key
					- Use the above public key to find out the xdc address
					- Use the above xdc address to check against the master node list from step 1(For the received TC epoch)
	*/
	if timeoutCert == nil {
		log.Debug("[verifyTC] TC is nil")
		return utils.ErrInvalidTC
	}
	if len(timeoutCert.Signatures) == 0 {
		log.Debug("[verifyTC] Invalid TC Signature is less or empty", "tcRound", timeoutCert.Round, "tcGapNumber", timeoutCert.GapNumber, "tcSignLen", 0)
		return utils.ErrInvalidTCSignatures
	}
	// Bound the peer-controlled gap before the snapshot lookup reads a header for it
	if !x.gapNumberInWindow(chain, timeoutCert.GapNumber) {
		log.Debug("[verifyTC] Disqualified TC, gap number is not a gap block within reach of the head", "tcGapNumber", timeoutCert.GapNumber, "tcRound", timeoutCert.Round)
		return errGapNumberOutOfWindow
	}
	// Bound the peer-controlled round before getTCEpochInfo walks back through historical epochs
	if !x.tcRoundInWindow(chain, timeoutCert.Round) {
		log.Debug("[verifyTC] Disqualified TC, round is too far behind current round", "tcRound", timeoutCert.Round, "tcGapNumber", timeoutCert.GapNumber)
		return errTCRoundOutOfWindow
	}

	snap, err := x.getSnapshot(chain, timeoutCert.GapNumber, true)
	if err != nil {
		log.Error("[verifyTC] Fail to get snapshot when verifying TC!", "tcGapNumber", timeoutCert.GapNumber)
		return fmt.Errorf("[verifyTC] Unable to get snapshot, %w", err)
	}
	if snap == nil || len(snap.NextEpochCandidates) == 0 {
		log.Error("[verifyTC] Something wrong with the snapshot from gapNumber", "messageGapNumber", timeoutCert.GapNumber, "snapshot", snap)
		return errors.New("empty master node lists from snapshot")
	}

	signedTimeoutObj := types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     timeoutCert.Round,
		GapNumber: timeoutCert.GapNumber,
	})
	signatures, duplicates, err := RecoverUniqueSigners(signedTimeoutObj, timeoutCert.Signatures)
	if err != nil {
		utils.SigFaultLog(err, log.Error)("[verifyTC] Error while getting unique signatures", "tcRound", timeoutCert.Round, "tcGapNumber", timeoutCert.GapNumber, "tcSignLen", len(timeoutCert.Signatures), "error", err)
		return err
	}

	if len(duplicates) != 0 {
		log.Warn("[verifyTC] duplicated signatures in TC", "count", len(duplicates), "tcRound", timeoutCert.Round)
	}

	epochInfo, err := x.getTCEpochInfo(chain, timeoutCert.Round)
	if err != nil {
		return err
	}

	certThreshold := x.config.V2.Config(uint64(timeoutCert.Round)).CertThreshold
	if float64(len(signatures)) < float64(epochInfo.MasternodesLen)*certThreshold {
		log.Debug("[verifyTC] Invalid TC Signature is less or empty", "tcRound", timeoutCert.Round, "tcGapNumber", timeoutCert.GapNumber, "tcSignLen", len(timeoutCert.Signatures), "certThreshold", float64(epochInfo.MasternodesLen)*certThreshold)
		return utils.ErrInvalidTCSignatures
	}

	// At most NumCPU goroutines run at once. After the first signature that
	// fails, the rest return on the cancelled context without recovering, so
	// a bad TC costs few recoveries; each still starts a goroutine, and a
	// throttled warning held back is still logged at Debug.
	eg, ctx := errgroup.WithContext(context.Background())
	eg.SetLimit(runtime.NumCPU())
	for _, sig := range signatures {
		eg.Go(func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			verified, _, err := x.verifyMsgSignature(signedTimeoutObj, sig, epochInfo.Masternodes)
			if err != nil {
				return fmt.Errorf("error while verifying TC message signatures, %w", err)
			}
			if !verified {
				return fmt.Errorf("fail to verify TC due to signature mis-match: %w", utils.ErrSignerNotMasternode)
			}
			return nil
		})
	}
	if err := eg.Wait(); err != nil {
		utils.SigFaultLog(err, log.Warn)("[verifyTC] TC signature verification failed", "tcRound", timeoutCert.Round, "tcGapNumber", timeoutCert.GapNumber, "tcSignLen", len(signatures), "error", err)
		return err
	}
	return nil
}

/*
1. Update highestTC
2. Check TC round >= node's currentRound. If yes, call setNewRound
*/
func (x *XDPoS_v2) processTC(blockChainReader consensus.ChainReader, timeoutCert *types.TimeoutCert) error {
	if timeoutCert.Round > x.highestTimeoutCert.Round {
		x.highestTimeoutCert = timeoutCert
	}
	if timeoutCert.Round >= x.currentRound {
		x.setNewRound(blockChainReader, timeoutCert.Round+1)
	}
	return nil
}

// Generate and send timeout into BFT channel.
/*
	1. timeout.round = currentRound
	2. Sign the signature
	3. send to broadcast channel
*/
func (x *XDPoS_v2) sendTimeout(chain consensus.ChainReader) error {
	// Construct the gapNumber
	var gapNumber uint64
	currentBlockHeader := chain.CurrentHeader()
	isEpochSwitch, epochNum, err := x.isEpochSwitchAtRound(x.currentRound, currentBlockHeader)
	if err != nil {
		log.Error("[sendTimeout] Error while checking if the currentBlock is epoch switch", "currentRound", x.currentRound, "currentBlockNum", currentBlockHeader.Number, "currentBlockHash", currentBlockHeader.Hash(), "epochNum", epochNum)
		return err
	}

	if isEpochSwitch {
		// Notice this +1 is because we expect a block whos is the child of currentHeader
		currentNumber := currentBlockHeader.Number.Uint64() + 1
		gapNumber, _ = x.config.GapBlockNumber(currentNumber)
		log.Debug("[sendTimeout] is epoch switch when sending out timeout message", "currentNumber", currentNumber, "gapNumber", gapNumber)
	} else {
		epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{currentBlockHeader}, currentBlockHeader.Hash())
		if err != nil {
			log.Error("[sendTimeout] Error when trying to get current epoch switch info for a non-epoch block", "currentRound", x.currentRound, "currentBlockNum", currentBlockHeader.Number, "currentBlockHash", currentBlockHeader.Hash(), "epochNum", epochNum)
			return err
		}
		gapNumber, _ = x.config.GapBlockNumber(epochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64())
		log.Debug("[sendTimeout] non-epoch-switch block found its epoch block and calculated the gapNumber", "epochSwitchInfo.EpochSwitchBlockInfo.Number", epochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64(), "gapNumber", gapNumber)
	}

	signer, signedHash, err := x.signSignature(types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     x.currentRound,
		GapNumber: gapNumber,
	}))
	if err != nil {
		log.Error("[sendTimeout] signSignature when sending out TC", "Error", err, "round", x.currentRound, "gap", gapNumber)
		return err
	}
	timeoutMsg := &types.Timeout{
		Round:     x.currentRound,
		Signature: signedHash,
		GapNumber: gapNumber,
	}

	timeoutMsg.SetSigner(signer)
	log.Warn("[sendTimeout] Timeout message generated, ready to send!", "timeoutMsgRound", timeoutMsg.Round, "timeoutMsgGapNumber", timeoutMsg.GapNumber, "whosTurn", x.whosTurn)
	err = x.timeoutHandler(chain, timeoutMsg)
	// Resend a duplicate so a stuck round still reaches TimeoutSyncThreshold.
	if err != nil && !errors.Is(err, utils.ErrDuplicatePoolSigner) {
		log.Error("TimeoutHandler error", "TimeoutRound", timeoutMsg.Round, "Error", err)
		return err
	}
	x.broadcastToBftChannel(timeoutMsg)
	return nil
}

/*
Function that will be called by timer when countdown reaches its threshold.
In the engine v2, we would need to broadcast timeout messages to other peers
*/
func (x *XDPoS_v2) OnCountdownTimeout(time time.Time, chain interface{}) error {
	// A callback armed before Close can outlive the engine. Leave before the
	// chain cast below, or the nil reader a stopped chain hands over panics.
	if x.quitClosed() {
		return nil
	}
	x.lock.Lock()
	defer x.lock.Unlock()
	// Close waits for a callback that got this far under x.lock, so the check
	// above can be stale by now: the engine may have shut down while this
	// callback was waiting for the lock.
	if x.quitClosed() {
		return nil
	}
	// A rewind to or below the v2 switch block leaves the timer running with no highestQC to send.
	if !x.isInitilised {
		return nil
	}

	// Check if we are within the master node list
	allow := x.allowedToSend(chain.(consensus.ChainReader), chain.(consensus.ChainReader).CurrentHeader(), "timeout")
	if !allow {
		return nil
	}

	err := x.sendTimeout(chain.(consensus.ChainReader))
	if err != nil {
		log.Error("Error while sending out timeout message at time: ", "time", time, "err", err)
		return err
	}

	x.timeoutCount++
	if x.timeoutCount%x.config.V2.GetCurrentConfig().TimeoutSyncThreshold == 0 {
		syncInfo := x.getSyncInfo()
		log.Info("[OnCountdownTimeout] Timeout sync threshold reached, send syncInfo message", "QC round", syncInfo.HighestQuorumCert.ProposedBlockInfo.Round, "QC num", syncInfo.HighestQuorumCert.ProposedBlockInfo.Number, "QC sigs", len(syncInfo.HighestQuorumCert.Signatures), "TC round", syncInfo.HighestTimeoutCert.Round, "TC sigs", len(syncInfo.HighestTimeoutCert.Signatures))
		x.broadcastToBftChannel(syncInfo)
	}

	return nil
}

func (x *XDPoS_v2) hygieneTimeoutPool() {
	x.lock.RLock()
	currentRound := x.currentRound
	x.lock.RUnlock()
	timeoutPoolKeys := x.timeoutPool.PoolObjKeysList()

	// Extract round number
	for _, k := range timeoutPoolKeys {
		keyedRound, err := strconv.ParseInt(strings.Split(k, ":")[0], 10, 64)
		if err != nil {
			log.Error("[hygieneTimeoutPool] Error while trying to get keyedRound inside pool", "Error", err)
			continue
		}
		// Clean up any timeouts round that is 10 rounds older
		if keyedRound < int64(currentRound)-utils.PoolHygieneRound {
			log.Debug("[hygieneTimeoutPool] Cleaned timeout pool at round", "Round", keyedRound, "CurrentRound", currentRound, "Key", k)
			x.timeoutPool.ClearByPoolKey(k)
		}
	}
}

func (x *XDPoS_v2) ReceivedTimeouts() map[string]map[common.Hash]utils.PoolObj {
	return x.timeoutPool.Get()
}
