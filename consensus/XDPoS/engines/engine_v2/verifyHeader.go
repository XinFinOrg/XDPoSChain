package engine_v2

import (
	"bytes"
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
// matches the list this node derives. From TIPValidatorOrderBlock on, the order
// has to match too: it is the next epoch's leader schedule, so a permutation of
// the right set would let the proposer choose who leads which round. Below the
// fork the lists are compared as sets, the rule those headers were accepted
// under, so a full sync replays them unchanged.
func validatorsMatch(config *params.ChainConfig, number *big.Int, expected, actual []common.Address) bool {
	if config.IsTIPValidatorOrder(number) {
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

		// if fullVerify, verify masternodes and penalties; else use them inside header
		if fullVerify {
			localMasterNodes, localPenalties, err := x.calcMasternodes(chain, header.Number, header.ParentHash, round)
			if err != nil {
				log.Error("[verifyHeader] Fail to calculate master nodes list with penalty", "Number", header.Number, "Hash", header.Hash())
				return err
			}

			validatorsAddress := common.ExtractAddressFromBytes(header.Validators)
			if !validatorsMatch(chain.Config(), header.Number, localMasterNodes, validatorsAddress) {
				for i, addr := range localMasterNodes {
					log.Warn("[verifyHeader] localMasterNodes", "i", i, "addr", addr.Hex())
				}
				for i, addr := range validatorsAddress {
					log.Warn("[verifyHeader] validatorsAddress", "i", i, "addr", addr.Hex())
				}
				return utils.ErrValidatorsNotLegit
			}
			// On a subnet, use the validated header.Validators order for the
			// leader check so fullVerify=true matches fullVerify=false and
			// subsequent blocks in the epoch. Non-subnet chains keep the
			// computed localMasterNodes order.
			if x.config.IsSubnet {
				masterNodes = validatorsAddress
			} else {
				masterNodes = localMasterNodes
			}

			// A subnet epoch switch carries no penalties, which the gap block
			// rules below enforce.
			penaltiesAddress := common.ExtractAddressFromBytes(header.Penalties)
			if !x.config.IsSubnet && !utils.CompareSignersLists(localPenalties, penaltiesAddress) {
				for i, addr := range localPenalties {
					log.Warn("[verifyHeader] localPenalties", "i", i, "addr", addr.Hex())
				}
				for i, addr := range penaltiesAddress {
					log.Warn("[verifyHeader] penaltiesAddress", "i", i, "addr", addr.Hex())
				}
				return utils.ErrPenaltiesNotLegit
			}
		} else {
			masterNodes = common.ExtractAddressFromBytes(header.Validators)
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
		masterNodes = x.GetMasternodes(chain, header)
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
