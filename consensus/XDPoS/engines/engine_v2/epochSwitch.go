package engine_v2

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// errEpochSwitchHeaderNotFound reports that getEpochSwitchInfo, or one of its recursive
// calls, could not read a header by hash from this node's database. Callers that walk this
// node's own chain mark it as missing history; it is left untyped for header verification.
var errEpochSwitchHeaderNotFound = errors.New("[getEpochSwitchInfo] can not find header from db")

// Given header and its hash, get epoch switch info from the epoch switch block of that epoch,
// headers is allow to be nil. if not nil, headers contain header (as last item) and its parents if any, which can be used to avoid
// fetching from the database during recursive lookups (useful during VerifyHeaders).
func (x *XDPoS_v2) getEpochSwitchInfo(chain consensus.ChainReader, headers []*types.Header, hash common.Hash) (*types.EpochSwitchInfo, error) {
	epochSwitchInfo, ok := x.epochSwitches.Get(hash)
	if ok && epochSwitchInfo != nil {
		log.Debug("[getEpochSwitchInfo] cache hit", "number", epochSwitchInfo.EpochSwitchBlockInfo.Number, "hash", hash.Hex())
		return epochSwitchInfo, nil
	}
	var h *types.Header
	if len(headers) > 0 {
		h = headers[len(headers)-1]
	}
	if h == nil {
		log.Debug("[getEpochSwitchInfo] header doesn't provide, get header by hash", "hash", hash.Hex())
		h = chain.GetHeaderByHash(hash)
		if h == nil {
			return nil, fmt.Errorf("%w hash %v", errEpochSwitchHeaderNotFound, hash.Hex())
		}
	} else {
		if h.Hash() != hash {
			return nil, fmt.Errorf("[getEpochSwitchInfo] header hash not match, header hash %v, input hash %v", h.Hash().Hex(), hash.Hex())
		}
	}
	isEpochSwitch, _, err := x.IsEpochSwitch(h)
	if err != nil {
		return nil, err
	}
	if isEpochSwitch {
		log.Debug("[getEpochSwitchInfo] header is epoch switch", "hash", hash.Hex(), "number", h.Number.Uint64())
		if h.Number.Sign() == 0 {
			log.Warn("[getEpochSwitchInfo] block 0, init epoch differently")
			// handle genesis block differently as follows
			masternodes := common.ExtractAddressFromBytes(h.Extra[32 : len(h.Extra)-65])
			penalties := []common.Address{}
			standbynodes := []common.Address{}
			epochSwitchInfo := &types.EpochSwitchInfo{
				Penalties:      penalties,
				Standbynodes:   standbynodes,
				Masternodes:    masternodes,
				MasternodesLen: len(masternodes),
				EpochSwitchBlockInfo: &types.BlockInfo{
					Hash:   hash,
					Number: h.Number,
					Round:  0,
				},
			}
			x.epochSwitches.Add(hash, epochSwitchInfo)
			return epochSwitchInfo, nil
		}
		quorumCert, round, masternodes, err := x.getExtraFields(h)
		if err != nil {
			log.Error("[getEpochSwitchInfo] get extra field", "err", err, "number", h.Number.Uint64())
			return nil, err
		}
		if len(masternodes) == 0 {
			return nil, fmt.Errorf("masternodes list is empty at epoch switch block %v", h.Number.Uint64())
		}

		penalties := common.ExtractAddressFromBytes(h.Penalties)
		standbynodes := []common.Address{}
		snap, err := x.getSnapshot(chain, h.Number.Uint64(), false)
		if err != nil {
			// While syncing, snapshots for old blocks may not be built yet, so
			// standbynodes can't be derived — expected and benign, log at Debug.
			// At a synced head a missing snapshot is unexpected, so Warn instead.
			if x.HookSyncing != nil && x.HookSyncing() {
				log.Debug("[getEpochSwitchInfo] getSnapshot has error, cannot get standbynodes, fast syncing", "err", err)
			} else {
				log.Warn("[getEpochSwitchInfo] getSnapshot has error, cannot get standbynodes", "err", err)
			}
		} else {
			standbynodes = standbynodesFromSnapshot(snap, masternodes, penalties)
		}

		epochSwitchInfo := &types.EpochSwitchInfo{
			Penalties:      penalties,
			Standbynodes:   standbynodes,
			Masternodes:    masternodes,
			MasternodesLen: len(masternodes),
			EpochSwitchBlockInfo: &types.BlockInfo{
				Hash:   hash,
				Number: h.Number,
				Round:  round,
			},
		}
		if quorumCert != nil {
			epochSwitchInfo.EpochSwitchParentBlockInfo = quorumCert.ProposedBlockInfo
		}

		x.epochSwitches.Add(hash, epochSwitchInfo)
		return epochSwitchInfo, nil
	}

	var potentialParentHeaders []*types.Header
	if len(headers) > 0 {
		potentialParentHeaders = headers[:len(headers)-1]
	}
	epochSwitchInfo, err = x.getEpochSwitchInfo(chain, potentialParentHeaders, h.ParentHash)
	if err != nil {
		log.Error("[getEpochSwitchInfo] recursive error", "err", err, "hash", hash.Hex(), "number", h.Number.Uint64())
		return nil, err
	}

	log.Debug("[getEpochSwitchInfo] get epoch switch info recursively", "hash", hash.Hex(), "number", h.Number.Uint64())
	x.epochSwitches.Add(hash, epochSwitchInfo)
	return epochSwitchInfo, nil
}

func standbynodesFromSnapshot(snap *SnapshotV2, masternodes, penalties []common.Address) []common.Address {
	candidates := snap.NextEpochCandidates
	if len(masternodes) == len(candidates) {
		return []common.Address{}
	}
	standbynodes := common.RemoveItemFromArray(candidates, masternodes)
	return common.RemoveItemFromArray(standbynodes, penalties)
}

// IsEpochSwitchAtRound() is used by miner to check whether it mines a block in the same epoch with parent
func (x *XDPoS_v2) isEpochSwitchAtRound(round types.Round, parentHeader *types.Header) (bool, uint64, error) {
	epochNum := x.config.V2.SwitchEpoch + uint64(round)/x.config.Epoch
	// if parent is last v1 block and this is first v2 block, this is treated as epoch switch
	if parentHeader.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		return true, epochNum, nil
	}

	_, parentRound, _, err := x.getExtraFields(parentHeader)
	if err != nil {
		log.Error("[IsEpochSwitch] decode header error", "err", err, "header", parentHeader, "extra", common.Bytes2Hex(parentHeader.Extra))
		return false, 0, err
	}
	if round <= parentRound {
		// this round is no larger than parentRound, should return false
		return false, epochNum, nil
	}

	epochStartRound := round - round%types.Round(x.config.Epoch)
	return parentRound < epochStartRound, epochNum, nil
}

func (x *XDPoS_v2) GetCurrentEpochSwitchBlock(chain consensus.ChainReader, blockNum *big.Int) (uint64, uint64, error) {
	header := chain.GetHeaderByNumber(blockNum.Uint64())
	if header == nil {
		return 0, 0, fmt.Errorf("header %d not found", blockNum.Uint64())
	}
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{header}, header.Hash())
	if err != nil {
		log.Error("[GetCurrentEpochSwitchBlock] Fail to get epoch switch info", "Num", header.Number, "Hash", header.Hash())
		return 0, 0, err
	}

	currentCheckpointNumber := epochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64()
	epochNum := x.config.V2.SwitchEpoch + uint64(epochSwitchInfo.EpochSwitchBlockInfo.Round)/x.config.Epoch
	return currentCheckpointNumber, epochNum, nil
}

// isV2EpochSwitch evaluates the XDPoS V2 epoch-switch rule from already-decoded
// V2 extra fields. parentIsSwitchBlock is true when the parent is V2.SwitchBlock
// (the first V2 block).
func isV2EpochSwitch(cfg *params.XDPoSConfig, round types.Round, quorumCert *types.QuorumCert) (isSwitch, parentIsSwitchBlock bool) {
	if cfg == nil || cfg.Epoch == 0 || cfg.V2 == nil || cfg.V2.SwitchBlock == nil {
		return false, false
	}
	if quorumCert == nil || quorumCert.ProposedBlockInfo == nil || quorumCert.ProposedBlockInfo.Number == nil {
		return false, false
	}
	if quorumCert.ProposedBlockInfo.Number.Cmp(cfg.V2.SwitchBlock) == 0 {
		return true, true
	}
	epochStartRound := round - round%types.Round(cfg.Epoch)
	return quorumCert.ProposedBlockInfo.Round < epochStartRound, false
}

// IsV2EpochSwitchExtra reports whether a block at number with extraBytes is an
// XDPoS V2 epoch-switch block based solely on its decoded V2 extra fields
// (without mutating engine caches). Non-V2 heights or malformed inputs return
// false.
func IsV2EpochSwitchExtra(cfg *params.XDPoSConfig, number uint64, extraBytes []byte) bool {
	if cfg == nil || cfg.Epoch == 0 || cfg.V2 == nil || cfg.V2.SwitchBlock == nil {
		return false
	}
	if cfg.V2.SwitchBlock.Sign() >= 0 && (!cfg.V2.SwitchBlock.IsUint64() || number <= cfg.V2.SwitchBlock.Uint64()) {
		return false
	}
	var extra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(extraBytes, &extra); err != nil {
		return false
	}
	isSwitch, _ := isV2EpochSwitch(cfg, extra.Round, extra.QuorumCert)
	return isSwitch
}

func (x *XDPoS_v2) IsEpochSwitch(header *types.Header) (bool, uint64, error) {
	// Return true directly if we are examing the last v1 block. This could happen if the calling function is examing parent block
	if header.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		log.Info("[IsEpochSwitch] examing last v1 block")
		return true, header.Number.Uint64() / x.config.Epoch, nil
	}

	quorumCert, round, _, err := x.getExtraFields(header)
	if err != nil {
		log.Error("[IsEpochSwitch] decode header error", "err", err, "header", header, "extra", common.Bytes2Hex(header.Extra))
		return false, 0, err
	}
	epochNum := x.config.V2.SwitchEpoch + uint64(round)/x.config.Epoch
	isSwitch, parentIsSwitchBlock := isV2EpochSwitch(x.config, round, quorumCert)
	// if parent is last v1 block and this is first v2 block, this is treated as epoch switch
	if parentIsSwitchBlock {
		log.Info("[IsEpochSwitch] true, parent equals V2.SwitchBlock", "round", round, "number", header.Number.Uint64(), "hash", header.Hash())
		return true, epochNum, nil
	}
	var parentRound types.Round
	if quorumCert != nil && quorumCert.ProposedBlockInfo != nil {
		parentRound = quorumCert.ProposedBlockInfo.Round
	}
	log.Trace("[IsEpochSwitch]", "is", isSwitch, "parentRound", parentRound, "round", round, "number", header.Number.Uint64(), "epochNum", epochNum, "hash", header.Hash().Hex())
	// if isEpochSwitch, add to cache
	if isSwitch {
		x.round2epochBlockInfo.Add(round, &types.BlockInfo{
			Hash:   header.Hash(),
			Number: header.Number,
			Round:  round,
		})
	}
	return isSwitch, epochNum, nil
}

// GetEpochSwitchInfoBetween get epoch switch between begin and end headers
// Search backwardly from end number to begin number
func (x *XDPoS_v2) GetEpochSwitchInfoBetween(chain consensus.ChainReader, begin, end *types.Header) ([]*types.EpochSwitchInfo, error) {
	infos := make([]*types.EpochSwitchInfo, 0)
	// A single-block range never enters the strict loop below, so decide it from
	// the end header alone: report it only if it is itself an epoch switch.
	if begin.Number.Cmp(end.Number) == 0 {
		isEpochSwitch, _, err := x.IsEpochSwitch(end)
		if err != nil {
			return nil, err
		}
		if !isEpochSwitch {
			return infos, nil
		}
		epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{end}, end.Hash())
		if err != nil {
			log.Error("[GetEpochSwitchInfoBetween] Adaptor v2 getEpochSwitchInfo has error, potentially bug", "err", err)
			return nil, err
		}
		return append(infos, epochSwitchInfo), nil
	}
	// after the first iteration, it becomes nil since epoch switch info does not have header info
	iteratorHeader := end
	// after the first iteration, it becomes the parent hash of the epoch switch block
	iteratorHash := end.Hash()
	iteratorNum := end.Number
	// when iterator is strictly > begin number, do the search
	for iteratorNum.Cmp(begin.Number) > 0 {
		epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{iteratorHeader}, iteratorHash)
		if err != nil {
			log.Error("[GetEpochSwitchInfoBetween] Adaptor v2 getEpochSwitchInfo has error, potentially bug", "err", err)
			return nil, err
		}
		iteratorHeader = nil
		// V2 switch epoch switch info has nil parent
		if epochSwitchInfo.EpochSwitchParentBlockInfo == nil {
			break
		}
		iteratorHash = epochSwitchInfo.EpochSwitchParentBlockInfo.Hash
		iteratorNum = epochSwitchInfo.EpochSwitchBlockInfo.Number
		if iteratorNum.Cmp(begin.Number) >= 0 {
			infos = append(infos, epochSwitchInfo)
		}
	}
	// reverse the array
	for i := 0; i < len(infos)/2; i++ {
		infos[i], infos[len(infos)-1-i] = infos[len(infos)-1-i], infos[i]
	}
	return infos, nil
}
