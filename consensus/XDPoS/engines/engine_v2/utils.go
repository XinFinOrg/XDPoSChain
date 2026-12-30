package engine_v2

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sort"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/keccak"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"golang.org/x/sync/errgroup"
)

var secp256k1halfN = new(big.Int).Rsh(crypto.S256().Params().N, 1)

func sigHash(header *types.Header) (hash common.Hash) {
	if header.Subnet {
		// The encoding only fails on a base fee or a partial address, which a
		// subnet header never carries: decoding and Prepare both rule them out.
		// Should it happen, the empty hash fails the seal check of the header.
		hash, err := header.SubnetSealHash()
		if err != nil {
			log.Error("[sigHash] cannot encode subnet header", "number", header.Number, "err", err)
			return common.Hash{}
		}
		return hash
	}
	hasher := keccak.NewLegacyKeccak256()

	enc := []interface{}{
		header.ParentHash,
		header.UncleHash,
		header.Coinbase,
		header.Root,
		header.TxHash,
		header.ReceiptHash,
		header.Bloom,
		header.Difficulty,
		header.Number,
		header.GasLimit,
		header.GasUsed,
		header.Time,
		header.Extra,
		header.MixDigest,
		header.Nonce,
		header.Validators,
		header.Penalties,
	}
	if header.BaseFee != nil {
		enc = append(enc, header.BaseFee)
	}
	if err := rlp.Encode(hasher, enc); err != nil {
		panic("rlp.Encode fail: " + err.Error())
	}
	hasher.Sum(hash[:0])
	return hash
}

func ecrecover(header *types.Header, sigcache *utils.SigLRU) (common.Address, error) {
	// If the signature's already cached, return that
	hash := header.Hash()
	if address, known := sigcache.Get(hash); known {
		return address, nil
	}

	// Recover the public key and the Ethereum address
	pubkey, err := crypto.Ecrecover(sigHash(header).Bytes(), header.Validator)
	if err != nil {
		return common.Address{}, err
	}
	var signer common.Address
	copy(signer[:], crypto.Keccak256(pubkey[1:])[12:])

	sigcache.Add(hash, signer)
	return signer, nil
}

// Get masternodes address from checkpoint Header. Only used for v1 last block
func decodeMasternodesFromHeaderExtra(checkpointHeader *types.Header) []common.Address {
	extra := checkpointHeader.Extra
	minRequiredLen := utils.ExtraVanity + utils.ExtraSeal

	// Skip processing if extra length is below minimum threshold
	if len(extra) < minRequiredLen {
		return nil
	}

	addressTotalPayloadLen := len(extra) - minRequiredLen

	// Verify total payload length is exactly aligned to single address size
	if addressTotalPayloadLen%common.AddressLength != 0 {
		return nil
	}

	masternodeCount := addressTotalPayloadLen / common.AddressLength
	masternodes := make([]common.Address, masternodeCount)

	srcOffset := utils.ExtraVanity
	for i := range masternodes {
		copy(masternodes[i][:], extra[srcOffset:])
		srcOffset += common.AddressLength
	}

	return masternodes
}

func RecoverUniqueSigners(signedHash common.Hash, signatureList []types.Signature) ([]types.Signature, []types.Signature, error) {
	return recoverUniqueSigners(signedHash, signatureList, func(_ context.Context, hash common.Hash, sig types.Signature) (common.Address, error) {
		return recoverSigner(hash, sig)
	})
}

// recoverUniqueSigners is RecoverUniqueSigners with the signer recovery
// injected so tests can observe how many signatures were processed and when
// the worker context is canceled.
func recoverUniqueSigners(signedHash common.Hash, signatureList []types.Signature, recoverFn func(context.Context, common.Hash, types.Signature) (common.Address, error)) ([]types.Signature, []types.Signature, error) {
	if (signedHash == common.Hash{}) {
		return nil, nil, errors.New("signedHash cannot be empty")
	}
	if len(signatureList) == 0 {
		return []types.Signature{}, []types.Signature{}, nil
	}

	// The signatures come from a peer's certificate, so recover them on a
	// worker pool of at most NumCPU goroutines and stop at the first bad one:
	// a certificate is rejected whole, and its other signatures are not worth
	// recovering.
	signers := make([]common.Address, len(signatureList))
	jobs := make(chan int)
	eg, ctx := errgroup.WithContext(context.Background())
	for range min(runtime.NumCPU(), len(signatureList)) {
		eg.Go(func() error {
			for i := range jobs {
				if err := ctx.Err(); err != nil {
					return err
				}
				signature := signatureList[i]
				signer, err := recoverFn(ctx, signedHash, signature)
				if err != nil {
					log.Debug("[RecoverUniqueSigners] error while recovering public key", "error", err, "signature", common.Bytes2Hex(signature), "signedHash", signedHash.Hex())
					return err
				}
				signers[i] = signer

				// check flipped signature
				if !hasLowS(signature) {
					peerSigWarns.highS.log("[RecoverUniqueSigners] found evidence of attack", "signer", signer, "message", signedHash.Hex())
					return utils.ErrInvalidSignature
				}
			}
			return nil
		})
	}
send:
	for i := range signatureList {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break send
		}
	}
	close(jobs)
	if err := eg.Wait(); err != nil {
		return nil, nil, err
	}

	// Callers log the duplicates once, with their count.
	seen := make(map[common.Address]struct{}, len(signers))
	uniqueSigners := make([]types.Signature, 0, len(signers))
	duplicates := make([]types.Signature, 0)
	for i, signer := range signers {
		if _, ok := seen[signer]; ok {
			log.Debug("[RecoverUniqueSigners] duplicate signing found", "signer", signer, "signedMessage", signedHash.Hex(), "signature", signatureList[i])
			duplicates = append(duplicates, signatureList[i])
			continue
		}
		seen[signer] = struct{}{}
		uniqueSigners = append(uniqueSigners, signatureList[i])
	}
	return uniqueSigners, duplicates, nil
}

// signSignature signs signingHash and returns the signature with the address
// of the key that made it. Callers set that address as the message signer: the
// pools trust it, and Authorize may change x.signer once the lock is released.
func (x *XDPoS_v2) signSignature(signingHash common.Hash) (common.Address, types.Signature, error) {
	// Don't hold the signFn for the whole signing operation
	x.signLock.RLock()
	signer, signFn := x.signer, x.signFn
	x.signLock.RUnlock()

	if signFn == nil {
		return common.Address{}, nil, errors.New("signFn is nil")
	}
	signedHash, err := signFn(accounts.Account{Address: signer}, signingHash.Bytes())
	if err != nil {
		return common.Address{}, nil, fmt.Errorf("error %v while signing hash", err)
	}
	return signer, signedHash, nil
}

// pooledSignatures returns, for a QC or TC, one signature per signer of pooled
// that is in masternodes, ordered by signer address.
//
// It does not recover any signature. Each signer was recovered from its
// signature, with the low-S check, when the message was admitted:
// VerifyVoteMessage or VerifyTimeoutMessage for a network message, and
// verifyVotes for a vote pooled without a signer. Every entry under one pool
// key signs the same message, so the signatures are valid for the
// certificate. An entry with no signer is skipped, and a signer seen more than
// once is kept once and reported once in duplicates.
func pooledSignatures(pooled map[common.Hash]utils.PoolObj, masternodes []common.Address) (signatures []types.Signature, signers []common.Address, duplicates []common.Address) {
	allowed := make(map[common.Address]struct{}, len(masternodes))
	for _, mn := range masternodes {
		allowed[mn] = struct{}{}
	}
	type entry struct {
		signer common.Address
		hash   common.Hash
		sig    types.Signature
	}
	entries := make([]entry, 0, len(pooled))
	for hash, obj := range pooled {
		signer := obj.GetSigner()
		if signer == (common.Address{}) {
			continue
		}
		if _, ok := allowed[signer]; !ok {
			log.Debug("[pooledSignatures] signer not in masternode list", "signer", signer)
			continue
		}
		var sig types.Signature
		switch v := obj.(type) {
		case *types.Vote:
			sig = v.Signature
		case *types.Timeout:
			sig = v.Signature
		default:
			continue
		}
		entries = append(entries, entry{signer: signer, hash: hash, sig: sig})
	}
	sort.Slice(entries, func(i, j int) bool {
		if c := entries[i].signer.Cmp(entries[j].signer); c != 0 {
			return c < 0
		}
		return entries[i].hash.Cmp(entries[j].hash) < 0
	})
	for i, e := range entries {
		if i > 0 && e.signer == entries[i-1].signer {
			if len(duplicates) == 0 || duplicates[len(duplicates)-1] != e.signer {
				duplicates = append(duplicates, e.signer)
			}
			continue
		}
		signers = append(signers, e.signer)
		signatures = append(signatures, e.sig)
	}
	return signatures, signers, duplicates
}

// recoverSigner returns the address that signed hash. A signature that
// utils.CheckSignatureFormat rejects fails with ErrUnrecoverableSignature, and
// one that passes it but still does not recover with ErrInvalidSignature.
func recoverSigner(hash common.Hash, signature types.Signature) (common.Address, error) {
	var signer common.Address
	if err := utils.CheckSignatureFormat(signature); err != nil {
		return signer, err
	}
	pubkey, err := crypto.Ecrecover(hash.Bytes(), signature)
	if err != nil {
		return signer, fmt.Errorf("%w: %v", utils.ErrInvalidSignature, err)
	}
	copy(signer[:], crypto.Keccak256(pubkey[1:])[12:])
	return signer, nil
}

// verifyMsgSignature verifies a vote or timeout signature, or one in a peer's
// certificate, against masternodes. Its warnings are throttled, since a peer
// can make them for free.
func (x *XDPoS_v2) verifyMsgSignature(signedHashToBeVerified common.Hash, signature types.Signature, masternodes []common.Address) (bool, common.Address, error) {
	return verifySignature(signedHashToBeVerified, signature, masternodes, &peerSigWarns)
}

// verifySignature reports whether signature over hash is by one of
// masternodes, with a low S, and the address it recovers to. warns throttles
// its warnings; with nil, each is logged.
func verifySignature(hash common.Hash, signature types.Signature, masternodes []common.Address, warns *sigWarns) (bool, common.Address, error) {
	if len(masternodes) == 0 {
		return false, common.Address{}, errors.New("empty masternode list detected when verifying message signatures")
	}
	signerAddress, err := recoverSigner(hash, signature)
	if err != nil {
		return false, signerAddress, fmt.Errorf("error while verifying message: %w", err)
	}
	for _, mn := range masternodes {
		if mn == signerAddress {
			// check flipped signature
			if !hasLowS(signature) {
				warns.highSWarn().log("[verifyMsgSignature] found evidence of attack", "signer", signerAddress, "message", hash.Hex())
				return false, signerAddress, utils.ErrInvalidSignature
			}
			return true, signerAddress, nil
		}
	}
	warns.notMasternodeWarn().log("[verifyMsgSignature] signer is not part of masternode list", "signer", signerAddress, "masternodes", masternodes)
	return false, signerAddress, nil
}

// sigWarns throttles the warnings a peer can cause for free with a signature:
// a high S, or a key outside the committee.
type sigWarns struct {
	highS, notMasternode *warnThrottle
}

// peerSigWarns throttles the warnings for network messages and certificates.
// Header validation does not share it, so a flood of bad votes cannot hide a
// bad block's validator.
var peerSigWarns = sigWarns{
	highS:         &warnThrottle{interval: warnInterval},
	notMasternode: &warnThrottle{interval: warnInterval},
}

func (w *sigWarns) highSWarn() *warnThrottle {
	if w == nil {
		return nil
	}
	return w.highS
}

func (w *sigWarns) notMasternodeWarn() *warnThrottle {
	if w == nil {
		return nil
	}
	return w.notMasternode
}

const warnInterval = 30 * time.Second

// warnThrottle lets one warning through per interval and counts the ones it
// holds back, so the next warning can report them. A nil throttle lets every
// warning through.
type warnThrottle struct {
	interval   time.Duration
	next       atomic.Int64 // UnixNano before which warnings are held back
	suppressed atomic.Uint64
}

// allow reports whether a warning may be logged at now and, if so, how many
// were held back since the last one.
func (t *warnThrottle) allow(now time.Time) (bool, uint64) {
	if t == nil {
		return true, 0
	}
	next := t.next.Load()
	if now.UnixNano() < next || !t.next.CompareAndSwap(next, now.Add(t.interval).UnixNano()) {
		t.suppressed.Add(1)
		return false, 0
	}
	return true, t.suppressed.Swap(0)
}

// log logs msg at Warn if t allows it, with the count of warnings held back,
// and at Debug otherwise.
func (t *warnThrottle) log(msg string, ctx ...interface{}) {
	if ok, suppressed := t.allow(time.Now()); ok {
		log.Warn(msg, append(ctx, "suppressed", suppressed)...)
		return
	}
	log.Debug(msg, ctx...)
}

func (x *XDPoS_v2) getExtraFields(header *types.Header) (*types.QuorumCert, types.Round, []common.Address, error) {
	var masternodes []common.Address

	// last v1 block
	if header.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		masternodes = decodeMasternodesFromHeaderExtra(header)
		return nil, types.Round(0), masternodes, nil
	}

	// v2 block
	masternodes = x.GetMasternodesFromEpochSwitchHeader(header)
	var decodedExtraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(header.Extra, &decodedExtraField)
	if err != nil {
		log.Error("[getExtraFields] error on decode extra fields", "err", err, "extra", header.Extra)
		return nil, types.Round(0), masternodes, err
	}
	return decodedExtraField.QuorumCert, decodedExtraField.Round, masternodes, nil
}

func (x *XDPoS_v2) GetRoundNumber(header *types.Header) (types.Round, error) {
	// If not v2 yet, return 0
	if header.Number.Cmp(x.config.V2.SwitchBlock) <= 0 {
		return types.Round(0), nil
	} else {
		var decodedExtraField types.ExtraFields_v2
		err := utils.DecodeBytesExtraFields(header.Extra, &decodedExtraField)
		if err != nil {
			return types.Round(0), err
		}
		return decodedExtraField.Round, nil
	}
}

func (x *XDPoS_v2) GetSignersFromSnapshot(chain consensus.ChainReader, header *types.Header) ([]common.Address, error) {
	snap, err := x.getSnapshot(chain, header.Number.Uint64(), false)
	if err != nil {
		return nil, err
	}
	return snap.NextEpochCandidates, err
}

func (x *XDPoS_v2) CalculateMissingRounds(chain consensus.ChainReader, header *types.Header) (*utils.PublicApiMissedRoundsMetadata, error) {
	var missedRounds []utils.MissedRoundInfo
	switchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{header}, header.Hash())
	if err != nil {
		return nil, err
	}
	masternodes := switchInfo.Masternodes
	if len(masternodes) == 0 {
		return nil, fmt.Errorf("masternodes is empty in CalculateMissingRounds, number = %v, hash %#x", header.Number, header.Hash())
	}

	// Loop through from the epoch switch block to the current "header" block
	nextHeader := header
	for nextHeader.Number.Cmp(switchInfo.EpochSwitchBlockInfo.Number) > 0 {
		parentHeader := chain.GetHeaderByHash(nextHeader.ParentHash)
		if parentHeader == nil {
			return nil, fmt.Errorf("fail to get header by hash %v: ", nextHeader.ParentHash)
		}
		parentRound, err := x.GetRoundNumber(parentHeader)
		if err != nil {
			return nil, err
		}
		currRound, err := x.GetRoundNumber(nextHeader)
		if err != nil {
			return nil, err
		}
		// This indicates that an increment in the round number is missing during the block production process.
		if parentRound+1 != currRound {
			// We need to iterate from the parentRound to the currRound to determine which miner did not perform mining.
			for i := parentRound + 1; i < currRound; i++ {
				leaderIndex := uint64(i) % x.config.Epoch % uint64(len(masternodes))
				whosTurn := masternodes[leaderIndex]
				missedRounds = append(
					missedRounds,
					utils.MissedRoundInfo{
						Round:            i,
						Miner:            whosTurn,
						CurrentBlockHash: nextHeader.Hash(),
						CurrentBlockNum:  nextHeader.Number,
						ParentBlockHash:  parentHeader.Hash(),
						ParentBlockNum:   parentHeader.Number,
					},
				)
			}
		}
		// Assign the pointer to the next one
		nextHeader = parentHeader
	}
	missedRoundsMetadata := &utils.PublicApiMissedRoundsMetadata{
		EpochRound:       switchInfo.EpochSwitchBlockInfo.Round,
		EpochBlockNumber: switchInfo.EpochSwitchBlockInfo.Number,
		MissedRounds:     missedRounds,
	}

	return missedRoundsMetadata, nil
}

func (x *XDPoS_v2) getBlockByEpochNumberInCache(chain consensus.ChainReader, estRound types.Round) *types.BlockInfo {
	epochSwitchInCache := make([]*types.BlockInfo, 0)
	for r := estRound; r < estRound+types.Round(x.config.Epoch); r++ {
		blockInfo, ok := x.round2epochBlockInfo.Get(r)
		if ok && blockInfo != nil {
			epochSwitchInCache = append(epochSwitchInCache, blockInfo)
		}
	}
	if len(epochSwitchInCache) == 1 {
		return epochSwitchInCache[0]
	} else if len(epochSwitchInCache) == 0 {
		return nil
	}
	// when multiple cache hits, need to find the one in main chain
	for _, blockInfo := range epochSwitchInCache {
		header := chain.GetHeaderByNumber(blockInfo.Number.Uint64())
		if header == nil {
			continue
		}
		if header.Hash() == blockInfo.Hash {
			return blockInfo
		}
	}
	return nil
}

// errNoEpochSwitchInSearch reports that binarySearchBlockByEpochNumber read every header it
// needed and none of them is the epoch switch of the target epoch: all rounds of that epoch
// were missed, so the epoch has no switch block. It is not missing data.
var errNoEpochSwitchInSearch = errors.New("no epoch switch header in binary search (all rounds in this epoch are missed, which is very rare)")

func (x *XDPoS_v2) binarySearchBlockByEpochNumber(chain consensus.ChainReader, targetEpochNum uint64, start, end uint64) (*types.BlockInfo, *types.Header, error) {
	// `end` must be larger than the target and `start` could be the target
	for start < end {
		header := chain.GetHeaderByNumber((start + end) / 2)
		if header == nil {
			return nil, nil, fmt.Errorf("%w: header %d nil in binary search", consensus.ErrMissingHistoryBlock, (start+end)/2)
		}
		isEpochSwitch, epochNum, err := x.IsEpochSwitch(header)
		if err != nil {
			return nil, nil, err
		}
		if epochNum == targetEpochNum {
			_, round, _, err := x.getExtraFields(header)
			if err != nil {
				return nil, nil, err
			}
			if isEpochSwitch {
				return &types.BlockInfo{
					Hash:   header.Hash(),
					Round:  round,
					Number: header.Number,
				}, header, nil
			} else {
				end = header.Number.Uint64()
				// trick to shorten the search
				estStart := uint64(0)
				// if statement to avoid negative underflow
				roundModEpoch := uint64(round) % x.config.Epoch
				if end >= roundModEpoch {
					estStart = end - roundModEpoch
				}

				if start < estStart {
					start = estStart
				}
			}
		} else if epochNum > targetEpochNum {
			end = header.Number.Uint64()
		} else if epochNum < targetEpochNum {
			// if start keeps the same, means no result and the search is over
			nextStart := header.Number.Uint64()
			if nextStart == start {
				break
			}
			start = nextStart
		}
	}
	return nil, nil, errNoEpochSwitchInSearch
}

func (x *XDPoS_v2) GetBlockByEpochNumber(chain consensus.ChainReader, targetEpochNum uint64) (*types.BlockInfo, error) {
	if x.config.IsSubnet {
		return x.subnetGetBlockByEpochNumber(chain, targetEpochNum)
	}
	currentHeader := chain.CurrentHeader()
	if currentHeader == nil {
		return nil, errors.New("current header is nil")
	}
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{currentHeader}, currentHeader.Hash())
	if err != nil {
		return nil, err
	}
	epochNum := x.config.V2.SwitchEpoch + uint64(epochSwitchInfo.EpochSwitchBlockInfo.Round)/x.config.Epoch
	// if current epoch is this epoch, we early return the result
	if targetEpochNum == epochNum {
		return epochSwitchInfo.EpochSwitchBlockInfo, nil
	}
	if targetEpochNum > epochNum {
		return nil, fmt.Errorf("input epoch number > current epoch number, targetEpochNum:%d, epochNum:%d", targetEpochNum, epochNum)
	}
	if targetEpochNum < x.config.V2.SwitchEpoch {
		return nil, fmt.Errorf("input epoch number < v2 begin epoch number, targetEpochNum:%d, x.config.V2.SwitchEpoch:%d", targetEpochNum, x.config.V2.SwitchEpoch)
	}
	// the block's round should be in [estRound,estRound+Epoch-1]
	estRound := types.Round((targetEpochNum - x.config.V2.SwitchEpoch) * x.config.Epoch)
	// check the round2epochBlockInfo cache
	blockInfo := x.getBlockByEpochNumberInCache(chain, estRound)
	if blockInfo != nil {
		return blockInfo, nil
	}
	// if cache miss, we do search
	epoch := big.NewInt(int64(x.config.Epoch))
	estblockNumDiff := new(big.Int).Mul(epoch, big.NewInt(int64(epochNum-targetEpochNum)))
	estBlockNum := new(big.Int).Sub(epochSwitchInfo.EpochSwitchBlockInfo.Number, estblockNumDiff)
	if estBlockNum.Cmp(x.config.V2.SwitchBlock) == -1 {
		estBlockNum.Set(x.config.V2.SwitchBlock)
	}
	// if the targrt is close, we search brute-forcily
	closeEpochNum := uint64(2)
	if closeEpochNum >= epochNum-targetEpochNum {
		estBlockHeader := chain.GetHeaderByNumber(estBlockNum.Uint64())
		if estBlockHeader == nil {
			return nil, fmt.Errorf("fail to get est block header by number: %v", estBlockNum)
		}
		epochSwitchInfos, err := x.GetEpochSwitchInfoBetween(chain, estBlockHeader, currentHeader)
		if err != nil {
			return nil, err
		}
		for _, info := range epochSwitchInfos {
			epochNum := x.config.V2.SwitchEpoch + uint64(info.EpochSwitchBlockInfo.Round)/x.config.Epoch
			if epochNum == targetEpochNum {
				return info.EpochSwitchBlockInfo, nil
			}
		}
	}
	// else, we use binary search
	blockInfo, _, err = x.binarySearchBlockByEpochNumber(chain, targetEpochNum, estBlockNum.Uint64(), epochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64())
	return blockInfo, err
}

// hasLowS reports whether the signature's S value is in the lower half of the
// secp256k1 curve order, the canonical low-S form that prevents
// (r, s) -> (r, N-s) malleability.
func hasLowS(signature types.Signature) bool {
	if len(signature) != 65 {
		// Debug: a peer chooses the input. Both callers recover a key from the
		// signature first, which needs 65 bytes, so they never reach this.
		log.Debug("[hasLowS] invalid signature length", "length", len(signature), "signature", common.Bytes2Hex(signature))
		return false
	}
	s := new(big.Int).SetBytes(signature[32:64])
	isLowS := s.Cmp(secp256k1halfN) <= 0
	if !isLowS {
		log.Debug("[hasLowS] found a flipped signature",
			"r", common.Bytes2Hex(signature[0:32]),
			"s", common.Bytes2Hex(signature[32:64]),
			"v", signature[64],
			"signature", common.Bytes2Hex(signature))
	}
	return isLowS
}
