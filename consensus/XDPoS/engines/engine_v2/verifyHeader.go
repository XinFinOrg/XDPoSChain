package engine_v2

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc/eip1559"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// validatorsMatch reports whether an epoch-switch header's validator list
// matches the list this node derives. From TIPValidatorOrderBlock on (and
// always on subnets, whose config check also requires TIPValidatorOrderBlock
// to be 0), the order has to match too: it is the next epoch's leader schedule,
// so a permutation of the right set would let the proposer choose who leads
// which round and would diverge from Nethermind's XdcSubnetSealValidator. Below
// the fork on non-subnet chains the lists are compared as sets, the rule those
// headers were accepted under, so a full sync replays them unchanged.
func (x *XDPoS_v2) validatorsMatch(config *params.ChainConfig, number *big.Int, expected, actual []common.Address) bool {
	if (x != nil && x.config != nil && x.config.IsSubnet) || (config != nil && (config.IsTIPValidatorOrder(number) || config.IsSubnet())) {
		return slices.Equal(expected, actual)
	}
	return utils.CompareSignersLists(expected, actual)
}

// Verify individual header. Must not be called with x.lock held: ensureInitialised takes it.
func (x *XDPoS_v2) verifyHeader(chain consensus.ChainReader, header *types.Header, parents []*types.Header, fullVerify bool) error {
	if err := x.ensureInitialised(chain, header); err != nil {
		return err
	}

	_, ok := x.verifiedHeaders.Get(header.Hash())
	if ok {
		return nil
	}

	if header.Number == nil {
		return utils.ErrUnknownBlock
	}
	// The layout is part of the block hash, so a subnet only accepts subnet
	// headers and any other chain only legacy ones.
	if header.Subnet != x.config.IsSubnet {
		return utils.ErrInvalidHeaderLayout
	}

	if len(header.Validator) == 0 {
		// This should never happen, if it does, then it means the peer is sending us invalid data.
		return consensus.ErrNoValidatorSignatureV2
	} else if len(header.Validator) != 65 {
		return fmt.Errorf("invalid validator signature length %d, want 65", len(header.Validator))
	}

	if fullVerify {
		// Don't waste time checking blocks from the future
		if header.Time > uint64(time.Now().Unix()) {
			return consensus.ErrFutureBlock
		}
	}

	// Ensure that the block's timestamp isn't too close to it's parent
	var parent *types.Header
	number := header.Number.Uint64()

	if len(parents) > 0 {
		parent = parents[len(parents)-1]
	} else {
		parent = chain.GetHeader(header.ParentHash, number-1)
	}
	if parent == nil || parent.Number.Uint64() != number-1 || parent.Hash() != header.ParentHash {
		return consensus.ErrUnknownAncestor
	}

	// Ensure gas limit is consistent with parent
	err := misc.VerifyGaslimit(parent.GasLimit, header.GasLimit)
	if err != nil && parent.Number.Sign() != 0 { // skip genesis block
		return err
	}

	// Ensure gas used is less than or equal to gas limit
	if header.GasUsed > header.GasLimit {
		return fmt.Errorf("gas used exceeded gaslimit, gas used: %d, gas limit: %d", header.GasUsed, header.GasLimit)
	}

	// Verify this is a true v2 block first
	quorumCert, round, _, err := x.getExtraFields(header)
	if err != nil {
		log.Warn("[verifyHeader] decode extra field error", "err", err)
		return utils.ErrInvalidV2Extra
	}
	if quorumCert == nil {
		log.Warn("[verifyHeader] quorumCert is nil")
		return utils.ErrInvalidQuorumCert
	}

	minePeriod := uint64(x.config.V2.Config(uint64(round)).MinePeriod)
	if parent.Number.Uint64() >= x.config.V2.SwitchBlock.Uint64() && parent.Time+minePeriod > header.Time {
		log.Warn("[verifyHeader] Fail to verify header due to invalid timestamp", "ParentTime", parent.Time, "MinePeriod", minePeriod, "HeaderTime", header.Time, "Hash", header.Hash().Hex())
		return utils.ErrInvalidTimestamp
	}

	if round <= quorumCert.ProposedBlockInfo.Round {
		return utils.ErrRoundInvalid
	}

	err = x.verifyQC(chain, quorumCert, parents)
	if err != nil {
		log.Warn("[verifyHeader] fail to verify QC", "QCNumber", quorumCert.ProposedBlockInfo.Number, "QCsigLength", len(quorumCert.Signatures))
		return err
	}
	// Nonces must be 0x00..0 or 0xff..f, zeroes enforced on checkpoints
	if !bytes.Equal(header.Nonce[:], utils.NonceAuthVote) && !bytes.Equal(header.Nonce[:], utils.NonceDropVote) {
		return utils.ErrInvalidVote
	}
	// Ensure that the mix digest is zero as we don't have fork protection currently
	if header.MixDigest != (common.Hash{}) {
		return utils.ErrInvalidMixDigest
	}
	// Ensure that the block doesn't contain any uncles which are meaningless in XDPoS_v2.
	if header.UncleHash != utils.UncleHash {
		return utils.ErrInvalidUncleHash
	}
	// Verify the header's EIP-1559 attributes.
	if err := eip1559.VerifyEip1559Header(chain.Config(), parent, header); err != nil {
		return err
	}
	if header.Difficulty.Cmp(big.NewInt(1)) != 0 {
		return utils.ErrInvalidDifficulty
	}

	var masterNodes []common.Address
	isEpochSwitch, _, err := x.IsEpochSwitch(header) // Verify v2 block that is on the epoch switch
	if err != nil {
		log.Error("[verifyHeader] error when checking if header is epoch switch header", "Hash", header.Hash(), "Number", header.Number, "Error", err)
		return err
	}
	if isEpochSwitch {
		if !bytes.Equal(header.Nonce[:], utils.NonceDropVote) {
			return utils.ErrInvalidCheckpointVote
		}
		if len(header.Validators) == 0 {
			return utils.ErrEmptyEpochSwitchValidators
		}
		if len(header.Validators)%common.AddressLength != 0 {
			return utils.ErrInvalidCheckpointSigners
		}

		// Check the validator list against the gap snapshot when one exists and,
		// on a reduced check, the header does not read the bootstrap snapshot.
		// Otherwise use the header list only for this pass, or when the header
		// sits under a pinned fast-sync pivot.
		//
		// A reduced check does not recompute the penalties: they depend on the
		// signing transactions in the epoch's blocks, which a header chain cannot
		// serve. It checks the list against the snapshot candidates instead, and
		// full verification on import compares the penalties exactly.
		var (
			verifiedNodes []common.Address
			verifyErr     error
		)
		if fullVerify {
			verifiedNodes, verifyErr = x.VerifyEpochSwitchMasternodes(chain, header, round)
		} else {
			verifiedNodes, verifyErr = x.verifyEpochSwitchCandidates(chain, header, parents, round)
		}
		if verifyErr != nil {
			if !snapshotUnavailable(verifyErr) || (fullVerify && !x.HeaderOnFastSyncAnchor(header)) {
				log.Error("[verifyHeader] Fail to verify epoch switch master nodes", "Number", header.Number, "Hash", header.Hash(), "fullVerify", fullVerify, "err", verifyErr)
				return verifyErr
			}
			masterNodes = common.ExtractAddressFromBytes(header.Validators)
		} else {
			masterNodes = verifiedNodes
		}
	} else {
		if len(header.Validators) != 0 {
			log.Warn("[verifyHeader] Validators shall not have values in non-epochSwitch block", "Hash", header.Hash(), "Number", header.Number, "header.Validators", header.Validators)
			return utils.ErrInvalidFieldInNonEpochSwitch
		}
		if len(header.Penalties) != 0 && !x.config.IsSubnet {
			log.Warn("[verifyHeader] Penalties shall not have values in non-epochSwitch block", "Hash", header.Hash(), "Number", header.Number, "header.Penalties", header.Penalties)
			return utils.ErrInvalidFieldInNonEpochSwitch
		}
		epochSwitchInfo, err := x.getEpochSwitchInfo(chain, parents, header.ParentHash)
		if err != nil {
			log.Error("[verifyHeader] error when getting epoch switch info", "Hash", header.Hash(), "Number", header.Number, "Error", err)
			return err
		}
		masterNodes = epochSwitchInfo.Masternodes
	}

	verified, validatorAddress, err := verifySignature(sigHash(header), header.Validator, masterNodes, nil)
	if err != nil {
		for index, mn := range masterNodes {
			log.Error("[verifyHeader] masternode list during validator verification", "Masternode Address", mn.Hex(), "index", index)
		}
		log.Error("[verifyHeader] Error while verifying header validator signature", "BlockNumber", header.Number, "Hash", header.Hash().Hex(), "validator in hex", hexutil.Encode(header.Validator))
		return err
	}
	if !verified {
		log.Warn("[verifyHeader] Fail to verify the block validator as the validator address not within the masternode list", "BlockNumber", header.Number, "Hash", header.Hash().Hex(), "validatorAddress", validatorAddress.Hex())
		return utils.ErrValidatorNotWithinMasternodes
	}
	if validatorAddress != header.Coinbase {
		log.Warn("[verifyHeader] Header validator and coinbase address not match", "BlockNumber", header.Number, "Hash", header.Hash().Hex(), "validatorAddress", validatorAddress.Hex(), "coinbase", header.Coinbase.Hex())
		return utils.ErrCoinbaseAndValidatorMismatch
	}
	// Check the proposer is the leader
	curIndex := utils.Position(masterNodes, validatorAddress)
	leaderIndex := uint64(round) % x.config.Epoch % uint64(len(masterNodes))
	if masterNodes[leaderIndex] != validatorAddress {
		log.Warn("[verifyHeader] Invalid blocker proposer, not its turn", "curIndex", curIndex, "leaderIndex", leaderIndex, "Hash", header.Hash().Hex(), "masterNodes[leaderIndex]", masterNodes[leaderIndex], "validatorAddress", validatorAddress)
		return utils.ErrNotItsTurn
	}

	// Check subnet fields after the seal and leader turn so a forged or
	// off-turn block after a gap block cannot return ErrGapSnapshotUnavailable
	// and trigger pruned-ancestor rebuilds. An epoch switch can still return it
	// from calcMasternodes above, before its seal is checked against the
	// validators it lists itself; insertChain bounds that with its finality gate.
	if x.config.IsSubnet {
		if err := x.verifySubnetHeader(chain, header, fullVerify); err != nil {
			return err
		}
	}

	// Only a full verification is a verdict worth remembering: the cache does not record the
	// level a header was checked at, and every caller that consults it treats a hit as a
	// pass. Remembering a reduced check would therefore let a later full verification of the
	// same header answer nil without ever running its checks.
	if fullVerify {
		x.verifiedHeaders.Add(header.Hash(), struct{}{})
	}
	return nil
}

// snapshotUnavailable reports whether err is a gap snapshot this node does not
// have yet, rather than a validator list that disagreed with one it does have.
func snapshotUnavailable(err error) bool {
	return errors.Is(err, consensus.ErrGapSnapshotUnavailable) || errors.Is(err, consensus.ErrMissingCanonicalGapHeader)
}

// VerifyEpochSwitchMasternodes compares the header's validator and penalty
// lists with the gap snapshot. round is already decoded from the header.
// A missing snapshot is ErrGapSnapshotUnavailable or ErrMissingCanonicalGapHeader.
func (x *XDPoS_v2) VerifyEpochSwitchMasternodes(chain consensus.ChainReader, header *types.Header, round types.Round) ([]common.Address, error) {
	localMasterNodes, localPenalties, err := x.calcMasternodes(chain, header.Number, header.ParentHash, round)
	if err != nil {
		return nil, err
	}
	validatorsAddress := common.ExtractAddressFromBytes(header.Validators)
	if !x.validatorsMatch(chain.Config(), header.Number, localMasterNodes, validatorsAddress) {
		for i, addr := range localMasterNodes {
			log.Warn("[verifyHeader] localMasterNodes", "i", i, "addr", addr.Hex())
		}
		for i, addr := range validatorsAddress {
			log.Warn("[verifyHeader] validatorsAddress", "i", i, "addr", addr.Hex())
		}
		return nil, utils.ErrValidatorsNotLegit
	}
	// A subnet epoch switch carries no penalties, which verifySubnetHeader
	// enforces.
	penaltiesAddress := common.ExtractAddressFromBytes(header.Penalties)
	if !x.config.IsSubnet && !utils.CompareSignersLists(localPenalties, penaltiesAddress) {
		for i, addr := range localPenalties {
			log.Warn("[verifyHeader] localPenalties", "i", i, "addr", addr.Hex())
		}
		for i, addr := range penaltiesAddress {
			log.Warn("[verifyHeader] penaltiesAddress", "i", i, "addr", addr.Hex())
		}
		return nil, utils.ErrPenaltiesNotLegit
	}
	return localMasterNodes, nil
}

// verifyEpochSwitchCandidates is the reduced form of VerifyEpochSwitchMasternodes.
// It reads no block bodies: the penalty list is taken from the header, and the
// validator list has to be exactly the snapshot candidates without those
// penalties, capped as calcMasternodes caps it. A peer can therefore only drop
// candidates through the penalty list, never add an address the snapshot does
// not name. Whether the penalties themselves are right is left to full
// verification, which recomputes them from the signing transactions.
// RemoveItemFromArray keeps the candidates' order, so expected is in the order
// calcMasternodes would produce and validatorsMatch can apply the same order rule.
// A missing snapshot is ErrGapSnapshotUnavailable or ErrMissingCanonicalGapHeader.
//
// A switch that reads the bootstrap snapshot is reported as having no snapshot.
// Switches are placed by round, so this can be the second one too: a skipped
// round in the first v2 epoch puts it below SwitchBlock+Epoch, on the same gap
// block. The bootstrap snapshot is built from the v2 switch header the chain
// reader returns, which a reduced check has not verified either: reduced v1
// verification skips the checkpoint signer lists. The comparison would
// authenticate nothing, and it would reject an honest switch while a forged
// switch header is still the stored canonical one.
func (x *XDPoS_v2) verifyEpochSwitchCandidates(chain consensus.ChainReader, header *types.Header, parents []*types.Header, round types.Round) ([]common.Address, error) {
	if x.config.IsSubnet {
		// On a subnet, penalties live in the gap block snapshot rather than the
		// epoch switch header; derive=false reads only cached/stored snapshots
		// so reduced verification never opens state or runs HookPenalty.
		snap, err := x.subnetGapSnapshotForEpochSwitch(chain, header.Number.Uint64(), header.ParentHash, parents, false)
		if err != nil {
			return nil, err
		}
		maxMasternodes := x.config.V2.Config(uint64(round)).MaxMasternodes
		expected := subnetMasternodes(snap.NextEpochCandidates, snap.NextEpochPenalties, maxMasternodes)
		if !x.validatorsMatch(chain.Config(), header.Number, expected, common.ExtractAddressFromBytes(header.Validators)) {
			return nil, utils.ErrValidatorsNotLegit
		}
		return expected, nil
	}
	penalties := common.ExtractAddressFromBytes(header.Penalties)
	// calcMasternodes never assigns penalties to the first v2 block.
	firstV2 := header.Number.Cmp(new(big.Int).Add(x.config.V2.SwitchBlock, big.NewInt(1))) == 0
	if firstV2 && len(penalties) != 0 {
		return nil, utils.ErrPenaltiesNotLegit
	}
	if gap, _ := x.config.GapBlockNumber(header.Number.Uint64()); gap == x.bootstrapGapNumber() {
		return nil, fmt.Errorf("%w: epoch switch %d: its bootstrap snapshot comes from the unverified v2 switch header",
			consensus.ErrGapSnapshotUnavailable, header.Number)
	}
	snap, err := x.getSnapshot(chain, header.Number.Uint64(), false)
	if err != nil {
		return nil, err
	}
	expected := common.RemoveItemFromArray(snap.NextEpochCandidates, penalties)
	if maxMasternodes := x.config.V2.Config(uint64(round)).MaxMasternodes; len(expected) > maxMasternodes {
		expected = expected[:maxMasternodes]
	}
	if !x.validatorsMatch(chain.Config(), header.Number, expected, common.ExtractAddressFromBytes(header.Validators)) {
		return nil, utils.ErrValidatorsNotLegit
	}
	return expected, nil
}

// CheckEpochSwitchMasternodes is the execution-time form of the epoch-switch
// list check. A header whose gap snapshot is not available yet is refused,
// unless it sits on a fast-sync pivot the operator pinned by hash: that hash
// chain is what authenticates the list.
func (x *XDPoS_v2) CheckEpochSwitchMasternodes(chain consensus.ChainReader, header *types.Header) error {
	_, round, _, err := x.getExtraFields(header)
	if err != nil {
		return err
	}
	_, err = x.VerifyEpochSwitchMasternodes(chain, header, round)
	if err != nil && snapshotUnavailable(err) && x.HeaderOnFastSyncAnchor(header) {
		return nil
	}
	return err
}
