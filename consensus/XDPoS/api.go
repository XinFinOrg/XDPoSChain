// Copyright (c) 2018 XDPoSChain
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package XDPoS

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/params/chainconfigview"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

// API is a user facing RPC API to allow controlling the signer and voting
// mechanisms of the proof-of-authority scheme.
type API struct {
	chain consensus.ChainReader
	XDPoS *XDPoS
}

type V2BlockInfo struct {
	Hash       common.Hash
	Round      types.Round
	Number     *big.Int
	ParentHash common.Hash
	Committed  bool
	Miner      common.Hash
	Timestamp  uint64
	EncodedRLP string
	Error      string
}

type NetworkInformation struct {
	NetworkId                  *big.Int
	XDCValidatorAddress        common.Address
	RelayerRegistrationAddress common.Address
	XDCXListingAddress         common.Address
	XDCZAddress                common.Address
	LendingAddress             common.Address
	ConsensusConfigs           params.XDPoSConfig
	// Subnet metadata from the chain config, read by the subnet relayer and
	// services. Omitted when the config leaves them empty.
	NetworkName string `json:",omitempty"`
	Denom       string `json:",omitempty"`
}

type SignerTypes struct {
	CurrentNumber  int
	CurrentSigners []common.Address
	MissingSigners []common.Address
}

// MasternodesStatus reports the node set at a block, split into masternodes,
// penalties and standby nodes. From the TIPFixedReward or TIPProportionalReward fork
// onwards the standby pool is further broken into the protector and observer reward
// tiers (signalled by tipTieredReward); candidates beyond the tier caps stay in Standbynodes, so
// Masternodes + Penalty + Protector + Observer + Standbynodes still reconciles to
// the full candidate set.
type MasternodesStatus struct {
	Epoch           uint64
	Number          uint64
	Round           types.Round
	tipTieredReward bool // whether the protector/observer tiers are active at this block
	MasternodesLen  int
	Masternodes     []common.Address
	PenaltyLen      int
	Penalty         []common.Address
	ProtectorLen    int              `json:",omitempty"`
	Protectornodes  []common.Address `json:",omitempty"`
	ObserverLen     int              `json:",omitempty"`
	Observernodes   []common.Address `json:",omitempty"`
	StandbynodesLen int              `json:",omitempty"`
	Standbynodes    []common.Address `json:",omitempty"`
	Error           string           `json:",omitempty"`
}

type AccountEpochReward struct {
	EpochBlockNum   uint64
	Address         common.Address
	AccountStatus   AccountRewardStatus
	AccountReward   *big.Int
	DelegatedReward map[string]*big.Int
}

type TotalRewards struct {
	Address              common.Address
	StartBlockNum        uint64
	EndBlockNum          uint64
	TotalAccountReward   *big.Int
	TotalDelegatedReward map[string]*big.Int
}

type AccountRewardResponse struct {
	EpochRewards []AccountEpochReward
	Total        TotalRewards
}

type AccountRewardStatus string

type rewardFileName struct {
	epochBlockNum  int
	epochBlockHash common.Hash
}

const (
	statusMasternode    AccountRewardStatus = "MasterNode"
	statusProtectornode AccountRewardStatus = "ProtectorNode"
	statusObservernode  AccountRewardStatus = "ObserverNode"
)

type MessageStatus map[string]map[string]SignerTypes

type configBackend struct {
	chain consensus.ChainReader
}

func (b configBackend) GenesisHeader(_ context.Context) (*types.Header, error) {
	header := b.chain.GetHeaderByNumber(0)
	if header == nil {
		return nil, errors.New("genesis header not found")
	}
	return header, nil
}

func (b configBackend) CurrentHeader() *types.Header {
	return b.chain.CurrentHeader()
}

func (b configBackend) ChainConfig() *params.ChainConfig {
	return b.chain.Config()
}

// GetSnapshot retrieves the state snapshot at a given block.
func (api *API) GetSnapshot(number *rpc.BlockNumber) (*utils.PublicApiSnapshot, error) {
	// Retrieve the requested block number (or current if none requested)
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else if number.Int64() < 0 {
		return nil, fmt.Errorf("invalid block number %d", number.Int64())
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}
	// Ensure we have an actually valid block and return its snapshot
	if header == nil {
		return nil, utils.ErrUnknownBlock
	}
	return api.XDPoS.GetSnapshot(api.chain, header)
}

// GetSnapshotAtHash retrieves the state snapshot at a given block.
func (api *API) GetSnapshotAtHash(hash common.Hash) (*utils.PublicApiSnapshot, error) {
	header := api.chain.GetHeaderByHash(hash)
	if header == nil {
		return nil, utils.ErrUnknownBlock
	}
	return api.XDPoS.GetSnapshot(api.chain, header)
}

// GetSigners retrieves the list of authorized signers at the specified block.
func (api *API) GetSigners(number *rpc.BlockNumber) ([]common.Address, error) {
	// Retrieve the requested block number (or current if none requested)
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else if number.Int64() < 0 {
		return nil, fmt.Errorf("invalid block number %d", number.Int64())
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}
	// Ensure we have an actually valid block and return the signers from its snapshot
	if header == nil {
		return nil, utils.ErrUnknownBlock
	}

	return api.XDPoS.GetAuthorisedSignersFromSnapshot(api.chain, header)
}

// GetSignersAtHash retrieves the state snapshot at a given block.
func (api *API) GetSignersAtHash(hash common.Hash) ([]common.Address, error) {
	header := api.chain.GetHeaderByHash(hash)
	if header == nil {
		return nil, utils.ErrUnknownBlock
	}
	return api.XDPoS.GetAuthorisedSignersFromSnapshot(api.chain, header)
}

// GetMasternodesByNumber reports the node set at the given block: masternodes,
// penalties and standby nodes. From the TIPFixedReward or TIPProportionalReward fork
// onwards it also splits
// the standby pool into the protector and observer reward tiers (the standby list is
// already stake-descending, so the split is just a slice).
//
// The tiering is snapshot/consensus-consistent, not reward-payout-identical: it
// matches the epoch snapshot used here, whereas the reward hook reads live state.
func (api *API) GetMasternodesByNumber(number *rpc.BlockNumber) MasternodesStatus {
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else if *number == rpc.FinalizedBlockNumber {
		if info := api.XDPoS.EngineV2.GetLatestCommittedBlockInfo(); info != nil {
			header = api.chain.GetHeaderByHash(info.Hash)
		}
	} else if number.Int64() < 0 {
		return MasternodesStatus{
			Error: fmt.Sprintf("invalid block number %d", number.Int64()),
		}
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}

	if header == nil {
		if number == nil {
			return MasternodesStatus{
				Error: "can not get header by nil number",
			}
		}
		return MasternodesStatus{
			Error: fmt.Sprintf("can not get header by number %d", number.Int64()),
		}
	}

	round, err := api.XDPoS.EngineV2.GetRoundNumber(header)
	if err != nil {
		return MasternodesStatus{
			Error: err.Error(),
		}
	}

	epochNum := api.XDPoS.EngineV2.EpochNumber(header.Number.Uint64(), round)
	masterNodes := api.XDPoS.EngineV2.GetMasternodes(api.chain, header)
	penalties, err := api.XDPoS.EngineV2.GetPenalties(api.chain, header)
	if err != nil {
		return MasternodesStatus{
			Error: err.Error(),
		}
	}
	standbyPool, err := api.XDPoS.EngineV2.GetStandbynodes(api.chain, header)
	if err != nil {
		return MasternodesStatus{
			Error: err.Error(),
		}
	}

	info := MasternodesStatus{
		Epoch:           epochNum,
		Number:          header.Number.Uint64(),
		Round:           round,
		tipTieredReward: api.chain.Config().IsTIPTieredReward(header.Number),
		MasternodesLen:  len(masterNodes),
		Masternodes:     masterNodes,
		PenaltyLen:      len(penalties),
		Penalty:         penalties,
	}

	// Before the reward upgrade there are no tiers; the whole standby pool stays
	// standby (the caps are ignored in that case, so any value is fine here).
	if !info.tipTieredReward {
		info.splitStandbyPool(standbyPool, 0, 0)
		return info
	}

	cfg := api.XDPoS.config.V2.Config(uint64(round))
	info.splitStandbyPool(standbyPool, cfg.MaxProtectorNodes, cfg.MaxObserverNodes)
	return info
}

// splitStandbyPool partitions the stake-descending standby pool into the reward
// tiers. Before the TIPFixedReward or TIPProportionalReward fork the whole pool
// stays standby; from either fork onwards the protector and observer tiers take the top maxProtector and
// maxObserver candidates respectively, and any remainder stays standby. The three
// tiers always concatenate back to the full pool, so the totals reconcile.
func (info *MasternodesStatus) splitStandbyPool(standbyPool []common.Address, maxProtector, maxObserver int) {
	if !info.tipTieredReward {
		info.Standbynodes = standbyPool
		info.StandbynodesLen = len(standbyPool)
		return
	}

	protectorEnd := min(maxProtector, len(standbyPool))
	observerEnd := min(protectorEnd+maxObserver, len(standbyPool))

	info.Protectornodes = standbyPool[:protectorEnd]
	info.ProtectorLen = len(info.Protectornodes)
	info.Observernodes = standbyPool[protectorEnd:observerEnd]
	info.ObserverLen = len(info.Observernodes)
	info.Standbynodes = standbyPool[observerEnd:]
	info.StandbynodesLen = len(info.Standbynodes)
}

// Get current vote pool and timeout pool content and missing messages
func (api *API) GetLatestPoolStatus() MessageStatus {
	header := api.chain.CurrentHeader()
	masternodes := api.XDPoS.EngineV2.GetMasternodes(api.chain, header)

	receivedVotes := api.XDPoS.EngineV2.ReceivedVotes()
	receivedTimeouts := api.XDPoS.EngineV2.ReceivedTimeouts()
	info := make(MessageStatus)
	info["vote"] = make(map[string]SignerTypes)
	info["timeout"] = make(map[string]SignerTypes)

	calculateSigners(info["vote"], receivedVotes, masternodes)
	calculateSigners(info["timeout"], receivedTimeouts, masternodes)

	return info
}

func (api *API) GetV2BlockByHeader(header *types.Header, uncle bool) *V2BlockInfo {
	committed := false
	latestCommittedBlock := api.XDPoS.EngineV2.GetLatestCommittedBlockInfo()
	if latestCommittedBlock == nil {
		return &V2BlockInfo{
			Hash:  header.Hash(),
			Error: "can not find latest committed block from consensus",
		}
	}
	if header.Number.Uint64() <= latestCommittedBlock.Number.Uint64() {
		committed = true && !uncle
	}

	round, err := api.XDPoS.EngineV2.GetRoundNumber(header)

	if err != nil {
		return &V2BlockInfo{
			Hash:  header.Hash(),
			Error: err.Error(),
		}
	}

	encodeBytes, err := rlp.EncodeToBytes(header)
	if err != nil {
		return &V2BlockInfo{
			Hash:  header.Hash(),
			Error: err.Error(),
		}
	}

	block := &V2BlockInfo{
		Hash:       header.Hash(),
		ParentHash: header.ParentHash,
		Number:     header.Number,
		Round:      round,
		Committed:  committed,
		Miner:      header.Coinbase.Hash(),
		Timestamp:  header.Time,
		EncodedRLP: base64.StdEncoding.EncodeToString(encodeBytes),
	}
	return block
}

func (api *API) GetV2BlockByNumber(number *rpc.BlockNumber) *V2BlockInfo {
	header, err := api.getHeaderFromApiBlockNum(number)
	if err != nil {
		return &V2BlockInfo{
			Error: err.Error(),
		}
	}
	if header == nil {
		if number == nil {
			return &V2BlockInfo{
				Error: "can not find block from nil number",
			}
		} else {
			return &V2BlockInfo{
				Number: big.NewInt(number.Int64()),
				Error:  "can not find block from this number",
			}
		}
	}

	return api.GetV2BlockByHeader(header, false)
}

// Confirm V2 Block Committed Status
func (api *API) GetV2BlockByHash(blockHash common.Hash) *V2BlockInfo {
	header := api.chain.GetHeaderByHash(blockHash)
	if header == nil {
		return &V2BlockInfo{
			Hash:  blockHash,
			Error: "can not find block from this hash",
		}
	}

	// confirm this is on the main chain
	chainHeader := api.chain.GetHeaderByNumber(header.Number.Uint64())
	if chainHeader == nil {
		return &V2BlockInfo{
			Number: header.Number,
			Error:  "can not find chain header from this number",
		}
	}

	uncle := header.Hash() != chainHeader.Hash()
	return api.GetV2BlockByHeader(header, uncle)
}

func (api *API) NetworkInformation() NetworkInformation {
	info := NetworkInformation{}
	config := api.chain.Config()
	info.NetworkId = config.ChainID
	info.XDCValidatorAddress = common.MasternodeVotingSMCBinary
	info.LendingAddress = config.LendingRegistrationSMC
	info.RelayerRegistrationAddress = config.RelayerRegistrationSMC
	info.XDCXListingAddress = config.XDCXListingSMC
	info.XDCZAddress = config.TRC21IssuerSMC
	info.ConsensusConfigs = *api.XDPoS.config
	info.NetworkName = api.XDPoS.config.NetworkName
	info.Denom = api.XDPoS.config.Denom

	return info
}

// GetConfig returns the current and scheduled chain configuration view.
func (api *API) GetConfig(ctx context.Context) (*chainconfigview.ConfigResponse, error) {
	return chainconfigview.Build(ctx, configBackend{chain: api.chain})
}

/*
An API exclusively for V2 consensus, designed to assist in troubleshooting miners by identifying who mined during their allocated term.
*/
func (api *API) GetMissedRoundsInEpochByBlockNum(number *rpc.BlockNumber) (*utils.PublicApiMissedRoundsMetadata, error) {
	header, err := api.getHeaderFromApiBlockNum(number)
	if err != nil {
		return nil, err
	}
	if header == nil {
		if number == nil {
			return nil, errors.New("can not get header by nil number")
		}
		return nil, fmt.Errorf("can not get header by number %d", number.Int64())
	}
	return api.XDPoS.CalculateMissingRounds(api.chain, header)
}

func (api *API) getHeaderFromApiBlockNum(number *rpc.BlockNumber) (*types.Header, error) {
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else if *number == rpc.FinalizedBlockNumber {
		if info := api.XDPoS.EngineV2.GetLatestCommittedBlockInfo(); info != nil {
			header = api.chain.GetHeaderByHash(info.Hash)
		}
	} else if number.Int64() < 0 {
		return nil, fmt.Errorf("invalid block number %d", number.Int64())
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}
	return header, nil
}

func calculateSigners(message map[string]SignerTypes, pool map[string]map[common.Hash]utils.PoolObj, masternodes []common.Address) {
	for name, objs := range pool {
		var currentSigners []common.Address
		missingSigners := make([]common.Address, len(masternodes))
		copy(missingSigners, masternodes)

		num := len(objs)
		for _, obj := range objs {
			signer := obj.GetSigner()
			currentSigners = append(currentSigners, signer)
			for i, mn := range missingSigners {
				if mn == signer {
					missingSigners = append(missingSigners[:i], missingSigners[i+1:]...)
					break
				}
			}
		}
		message[name] = SignerTypes{
			CurrentNumber:  num,
			CurrentSigners: currentSigners,
			MissingSigners: missingSigners,
		}
	}
}

func (api *API) GetRewardByAccount(account common.Address, begin rpc.BlockNumber, end rpc.BlockNumber) (AccountRewardResponse, error) {
	rewardFileNames, err := api.getRewardFileNamesInRange(&begin, &end)
	if err != nil {
		return AccountRewardResponse{}, err
	}

	epochRewards := []AccountEpochReward{}
	for _, fileName := range rewardFileNames {
		header := api.chain.GetHeaderByHash(fileName.epochBlockHash)
		if header == nil {
			// this is the case when there is chain rollback but the reward files of the old chain still remain, skip the reward of unknown blockhash
			continue
		}
		if int(header.Number.Int64()) != fileName.epochBlockNum {
			log.Error("[GetRewardByAccount] block number mismatch in reward filename", "reward file blocknum", fileName.epochBlockNum, "header blocknum", int(header.Number.Int64()), "blockhash", header.Hash())
			return AccountRewardResponse{}, errors.New("reward file block number mismatch")
		}
		epochReward, err := getEpochReward(account, header)
		if err != nil {
			return AccountRewardResponse{}, err
		}
		epochRewards = append(epochRewards, epochReward)
	}

	total := TotalRewards{
		Address:              account,
		StartBlockNum:        uint64(begin.Int64()),
		EndBlockNum:          uint64(end.Int64()),
		TotalAccountReward:   big.NewInt(0),
		TotalDelegatedReward: make(map[string]*big.Int),
	}

	for _, reward := range epochRewards {
		if reward.AccountReward != nil {
			total.TotalAccountReward = new(big.Int).Add(total.TotalAccountReward, reward.AccountReward)
		}
		for k, v := range reward.DelegatedReward {
			_, exist := total.TotalDelegatedReward[k]
			if exist {
				total.TotalDelegatedReward[k] = new(big.Int).Add(total.TotalDelegatedReward[k], v)
			} else {
				total.TotalDelegatedReward[k] = v
			}
		}
	}

	response := AccountRewardResponse{
		EpochRewards: epochRewards,
		Total:        total,
	}
	return response, nil
}

func (api *API) getRewardFileNamesInRange(begin, end *rpc.BlockNumber) ([]rewardFileName, error) {
	beginHeader, err := api.getHeaderFromApiBlockNum(begin)
	if err != nil {
		if begin == nil {
			return nil, fmt.Errorf("can not get begin header from nil number, err: %w", err)
		}
		return nil, fmt.Errorf("can not get begin header from number %d, err: %w", begin.Int64(), err)
	}
	if beginHeader == nil {
		if begin == nil {
			return nil, errors.New("begin block number is nil")
		}
		return nil, fmt.Errorf("illegal begin block number %d", begin.Int64())
	}
	endHeader, err := api.getHeaderFromApiBlockNum(end)
	if err != nil {
		if end == nil {
			return nil, fmt.Errorf("can not get end header from nil number, err: %w", err)
		}
		return nil, fmt.Errorf("can not get end header from number %d, err: %w", end.Int64(), err)
	}
	if endHeader == nil {
		if end == nil {
			return nil, errors.New("end block number is nil")
		}
		return nil, fmt.Errorf("illegal end block number %d", end.Int64())
	}
	if beginHeader.Number.Cmp(endHeader.Number) > 0 {
		return nil, fmt.Errorf("illegal block numbers: begin(%d) > end(%d)", beginHeader.Number.Int64(), endHeader.Number.Int64())
	}
	diff := new(big.Int).Sub(endHeader.Number, beginHeader.Number).Int64()
	if diff < 0 {
		return nil, errors.New("illegal begin and end block number, begin > end")
	}
	if diff > 1_500_000 {
		return nil, errors.New("block range over limit of 1,500,000 blocks")
	}
	files, err := os.ReadDir(common.StoreRewardFolder)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no file in rewards folder")
	}

	rewardFileNames := make([]rewardFileName, 0, len(files))
	for _, file := range files {
		if !file.IsDir() {
			filePrefix, fileSuffix, found := strings.Cut(file.Name(), ".")
			if found {
				filePrefixInt, err := strconv.Atoi(filePrefix)
				if err != nil {
					log.Warn("[getEpochNumbersFromRewardFiles] found unknown filename format in rewards folder")
					return nil, err
				}
				fileSuffixHash := common.HexToHash(fileSuffix)
				rewardName := rewardFileName{
					epochBlockNum:  filePrefixInt,
					epochBlockHash: fileSuffixHash,
				}
				rewardFileNames = append(rewardFileNames, rewardName)
			}
		}
	}
	if len(rewardFileNames) == 0 {
		return nil, errors.New("no reward file in rewards folder")
	}

	slices.SortFunc(rewardFileNames, func(a, b rewardFileName) int {
		return a.epochBlockNum - b.epochBlockNum
	})
	startIndex, _ := slices.BinarySearchFunc(rewardFileNames, int(beginHeader.Number.Int64()), func(rfn rewardFileName, number int) int {
		return rfn.epochBlockNum - number
	})
	if startIndex == len(rewardFileNames) {
		// retrun early if startIndex is out of bounds
		return []rewardFileName{}, nil
	}
	endIndex, _ := slices.BinarySearchFunc(rewardFileNames, int(endHeader.Number.Int64()), func(rfn rewardFileName, number int) int {
		return rfn.epochBlockNum - number
	})
	if endIndex != len(rewardFileNames) {
		endIndex++ // include the endIndex file
	}

	// compact the slice's memory
	ret := rewardFileNames[startIndex:endIndex]
	return slices.Clip(ret), nil
}

func getEpochReward(account common.Address, header *types.Header) (AccountEpochReward, error) {
	path := filepath.Join(common.StoreRewardFolder, header.Number.String()+"."+header.Hash().Hex())
	file, err := os.Open(path)
	if err != nil {
		alternatePath := filepath.Join(common.StoreRewardFolder, header.Number.String()+"."+header.HashNoValidator().Hex())
		file, err = os.Open(alternatePath)
		if err != nil {
			log.Warn("[getEpochReward] rewards file not found", "path", path, "alternatePath", alternatePath)
			return AccountEpochReward{}, err
		}
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.UseNumber()

	var data map[string]interface{}
	if err := decoder.Decode(&data); err != nil {
		log.Warn("[getEpochReward] Failed to decode JSON:", "err", err)
		return AccountEpochReward{}, err
	}

	epochReward := AccountEpochReward{
		Address:         account,
		EpochBlockNum:   header.Number.Uint64(),
		DelegatedReward: make(map[string]*big.Int),
	}
	epochReward.getRewardAndStatus(strings.ToLower(account.String0x()), data)

	return epochReward, nil
}

// jsonNumberToBigInt parses a json.Number into a *big.Int, handling both plain
// decimal strings (e.g. "4500000000000000000") and scientific notation
// (e.g. "4.5e+21") that big.Int.SetString cannot parse directly.
func jsonNumberToBigInt(n json.Number) (*big.Int, bool) {
	s := n.String()
	// Try plain integer first — the common case.
	if i, ok := new(big.Int).SetString(s, 10); ok {
		return i, true
	}
	// Fall back to big.Float to handle scientific notation.
	f, _, err := new(big.Float).SetPrec(256).Parse(s, 10)
	if err != nil {
		log.Warn("[jsonNumberToBigInt] Failed to parse json.Number:", "number", s, "err", err)
		return nil, false
	}

	i, acc := f.Int(nil)
	if acc != big.Exact {
		// The value had a fractional part; truncate is the best we can do
		log.Warn("[jsonNumberToBigInt] json.Number is not an exact integer value", "number", s, "truncated", i.String(), "accuracy", acc)
	}

	return i, true
}

func (rewardObj *AccountEpochReward) getRewardAndStatus(account string, data map[string]interface{}) {
	if signersData, exists := data["signers"]; exists {
		if accountData, ok := signersData.(map[string]interface{})[account]; ok {
			nodeReward := accountData.(map[string]interface{})["reward"]
			delegatedReward := data["rewards"].(map[string]interface{})[account]
			rewardObj.AccountStatus = statusMasternode
			if nodeRewardBigInt, ok := jsonNumberToBigInt(nodeReward.(json.Number)); ok {
				rewardObj.AccountReward = nodeRewardBigInt
			}

			for k, v := range delegatedReward.(map[string]interface{}) {
				if delegatedBigInt, ok := jsonNumberToBigInt(v.(json.Number)); ok {
					rewardObj.DelegatedReward[k] = delegatedBigInt
				}
			}
			return
		}
	}

	if signersData, exists := data["signersProtector"]; exists {
		if accountData, ok := signersData.(map[string]interface{})[account]; ok {
			nodeReward := accountData.(map[string]interface{})["reward"]
			delegatedReward := data["rewardsProtector"].(map[string]interface{})[account]
			rewardObj.AccountStatus = statusProtectornode
			if nodeRewardBigInt, ok := jsonNumberToBigInt(nodeReward.(json.Number)); ok {
				rewardObj.AccountReward = nodeRewardBigInt
			}

			for k, v := range delegatedReward.(map[string]interface{}) {
				if delegatedBigInt, ok := jsonNumberToBigInt(v.(json.Number)); ok {
					rewardObj.DelegatedReward[k] = delegatedBigInt
				}
			}
			return
		}
	}

	if signersData, exists := data["signersObserver"]; exists {
		if accountData, ok := signersData.(map[string]interface{})[account]; ok {
			nodeReward := accountData.(map[string]interface{})["reward"]
			delegatedReward := data["rewardsObserver"].(map[string]interface{})[account]
			rewardObj.AccountStatus = statusObservernode
			if nodeRewardBigInt, ok := jsonNumberToBigInt(nodeReward.(json.Number)); ok {
				rewardObj.AccountReward = nodeRewardBigInt
			}

			for k, v := range delegatedReward.(map[string]interface{}) {
				if delegatedBigInt, ok := jsonNumberToBigInt(v.(json.Number)); ok {
					rewardObj.DelegatedReward[k] = delegatedBigInt
				}
			}
			return
		}
	}
}

func (api *API) GetEpochNumbersBetween(begin, end *rpc.BlockNumber) ([]uint64, error) {
	beginHeader, err := api.getHeaderFromApiBlockNum(begin)
	if err != nil {
		if begin == nil {
			return nil, fmt.Errorf("can not get begin header from nil number, err: %w", err)
		}
		return nil, fmt.Errorf("can not get begin header from number %d, err: %w", begin.Int64(), err)
	}
	if beginHeader == nil {
		if begin == nil {
			return nil, errors.New("begin block is nil")
		}
		return nil, fmt.Errorf("illegal begin block number %d", begin.Int64())
	}
	endHeader, err := api.getHeaderFromApiBlockNum(end)
	if err != nil {
		if end == nil {
			return nil, fmt.Errorf("can not get end header from nil number, err: %w", err)
		}
		return nil, fmt.Errorf("can not get end header from number %d, err: %w", end.Int64(), err)
	}
	if endHeader == nil {
		if end == nil {
			return nil, errors.New("end block number is nil")
		}
		return nil, fmt.Errorf("illegal end block number %d", end.Int64())
	}

	diff := new(big.Int).Sub(endHeader.Number, beginHeader.Number).Int64()
	if diff < 0 {
		return nil, errors.New("illegal begin and end block number, begin > end")
	}
	if diff > 50_000 {
		return nil, errors.New("block range over limit of 50,000 blocks")
	}
	epochSwitchInfos, err := api.XDPoS.GetEpochSwitchInfoBetween(api.chain, beginHeader, endHeader)
	if err != nil {
		return nil, err
	}
	epochSwitchNumbers := make([]uint64, len(epochSwitchInfos))
	for i, info := range epochSwitchInfos {
		epochSwitchNumbers[i] = info.EpochSwitchBlockInfo.Number.Uint64()
	}
	return epochSwitchNumbers, nil
}

/*
An API exclusively for V2 consensus, designed to assist in getting rewards of the epoch number.
Given the epoch number, search the epoch switch block.
*/
func (api *API) GetBlockInfoByV2EpochNum(epochNumber uint64) (*utils.EpochNumInfo, error) {
	thisEpoch, err := api.XDPoS.EngineV2.GetBlockByEpochNumber(api.chain, epochNumber)
	if err != nil {
		return nil, err
	}
	info := &utils.EpochNumInfo{
		EpochBlockHash:        thisEpoch.Hash,
		EpochRound:            &thisEpoch.Round,
		EpochFirstBlockNumber: thisEpoch.Number,
		EpochConsensusVersion: "v2",
	}
	nextEpoch, err := api.XDPoS.EngineV2.GetBlockByEpochNumber(api.chain, epochNumber+1)

	if err == nil {
		info.EpochLastBlockNumber = new(big.Int).Sub(nextEpoch.Number, big.NewInt(1))
	}
	return info, nil
}

func (api *API) CalculateBlockInfoByV1EpochNum(targetEpochNum uint64) (*utils.EpochNumInfo, error) {
	epoch := api.XDPoS.config.Epoch //900
	epochBlockNum := targetEpochNum*epoch + 1
	currentBlock := api.chain.CurrentHeader().Number.Uint64()
	if currentBlock < epochBlockNum {
		return nil, fmt.Errorf("epoch not reached: current block number %d, epoch block number %d", currentBlock, epochBlockNum)
	}

	epochLastBlockNum := epochBlockNum + epoch - 1

	return &utils.EpochNumInfo{
		EpochBlockHash:        api.chain.GetHeaderByNumber(epochBlockNum).Hash(),
		EpochFirstBlockNumber: big.NewInt(int64(epochBlockNum)),
		EpochLastBlockNumber:  big.NewInt(int64(epochLastBlockNum)),
		EpochConsensusVersion: "v1",
	}, nil
}

func (api *API) GetBlockInfoByEpochNum(epochNumber uint64) (*utils.EpochNumInfo, error) {
	if epochNumber < api.XDPoS.config.V2.SwitchEpoch {
		return api.CalculateBlockInfoByV1EpochNum(epochNumber)
	}
	return api.GetBlockInfoByV2EpochNum(epochNumber)
}

// GetSigningTxCountByEpoch returns the signing transaction count for ALL masternodes
// (including non-active ones) in the epoch that immediately precedes the epoch
// that starts at epochBlockNum, counted over the same window the reward hook uses
// when it pays that epoch at the following epoch switch:
//   - the sign slots are the blocks after the previous epoch switch block up to
//     epochBlockNum-1 when the v2 reward hook pays the epoch, which never counts an
//     epoch switch block as a sign slot; when the v1 reward hook pays it (the next
//     switch is a v1 checkpoint), the slots run up to epochBlockNum itself, since
//     that hook counts the closing checkpoint,
//   - signing txs are gathered up to the block before the next epoch switch, since
//     the signatures for the last slots of an epoch are often mined in the next one.
//
// If the next epoch switch is not mined yet, signing txs are gathered up to the
// current head, so the counts can still grow until that switch.
// epochBlockNum must be an epoch-switch block number that marks the start of an epoch.
// The first v2 block is not accepted: the reward hook does not end an epoch there, and
// the last v1 epoch is counted under the v2 switch block instead.
// The genesis block is an epoch switch block but no epoch precedes it, so its count
// is empty.
func (api *API) GetSigningTxCountByEpoch(epochBlockNum rpc.BlockNumber) (map[common.Address]uint64, error) {
	header, err := api.getHeaderFromApiBlockNum(&epochBlockNum)
	if err != nil {
		return nil, err
	}
	if header == nil {
		return nil, fmt.Errorf("block %d not found", epochBlockNum)
	}

	// isBoundary mirrors the reward hook: the first v2 block is an epoch switch to the
	// engine, but the hook does not end an epoch there.
	v2 := api.XDPoS.config.V2
	isBoundary := func(h *types.Header) (bool, error) {
		isSwitch, _, err := api.XDPoS.IsEpochSwitch(h)
		if err != nil || !isSwitch {
			return false, err
		}
		return v2 == nil || v2.SwitchBlock == nil || h.Number.Uint64() != v2.SwitchBlock.Uint64()+1, nil
	}

	isEpochSwitch, err := isBoundary(header)
	if err != nil {
		return nil, err
	}
	if !isEpochSwitch {
		return nil, fmt.Errorf("block %d is not an epoch switch block", epochBlockNum)
	}

	// The v1 engine counts block 0 as the epoch switch that opens epoch 0, so the genesis
	// block passes the guard above, yet nothing precedes it: there is no range of blocks to
	// walk and no signing to count, so the answer is an empty count. Without this the
	// epochBlockNum-1 below would underflow to 2^64-1 and the walk would fail looking for a
	// header at a number that cannot exist.
	if header.Number.Uint64() == 0 {
		return map[common.Address]uint64{}, nil
	}

	// sigData maps blockHash -> list of signers who signed for that block
	sigData := make(map[common.Hash][]common.Address)
	collect := func(h *types.Header) error {
		signingTxs, ok := api.XDPoS.GetCachedSigningTxs(h.Hash())
		if !ok {
			block := api.chain.GetBlock(h.Hash(), h.Number.Uint64())
			if block == nil {
				return fmt.Errorf("failed to get block at number %d hash %s", h.Number.Uint64(), h.Hash().Hex())
			}
			signingTxs = api.XDPoS.CacheSigningTxs(h.Hash(), block.Transactions())
		}
		for _, tx := range signingTxs {
			blkHash := common.BytesToHash(tx.Data()[len(tx.Data())-32:])
			from := *tx.From()
			sigData[blkHash] = append(sigData[blkHash], from)
		}
		return nil
	}

	// Walk backwards from epochBlockNum-1 to the block after the previous epoch switch
	// block. These are the blocks whose sign slots are counted.
	mapBlkHash := map[uint64]common.Hash{}
	// An epoch that closes before the v2 switch block is paid by the v1 reward hook
	// (contracts.GetRewardForCheckpoint), whose slots end at the closing checkpoint itself.
	// The last v1 epoch closes at the v2 switch block and is paid by the v2 hook.
	if v2 == nil || v2.SwitchBlock == nil || header.Number.Cmp(v2.SwitchBlock) < 0 {
		mapBlkHash[header.Number.Uint64()] = header.Hash()
	}
	h := header
	for i := header.Number.Uint64() - 1; ; i-- {
		parentHash := h.ParentHash
		h = api.chain.GetHeader(parentHash, i)
		if h == nil {
			return nil, fmt.Errorf("failed to get header at number %d hash %s", i, parentHash.Hex())
		}
		prevIsEpochSwitch, err := isBoundary(h)
		if err != nil {
			return nil, err
		}
		if prevIsEpochSwitch {
			break
		}
		mapBlkHash[i] = h.Hash()
		if err := collect(h); err != nil {
			return nil, err
		}
		if i == 0 {
			break
		}
	}

	// Walk forward from epochBlockNum to the block before the next epoch switch block,
	// or to the head if it is not mined yet, for signatures mined late.
	for i := header.Number.Uint64(); ; i++ {
		h := header
		if i > header.Number.Uint64() {
			if h = api.chain.GetHeaderByNumber(i); h == nil {
				break
			}
			nextIsEpochSwitch, err := isBoundary(h)
			if err != nil {
				return nil, err
			}
			if nextIsEpochSwitch {
				break
			}
		}
		if err := collect(h); err != nil {
			return nil, err
		}
	}

	// Count signings: for each block at MergeSignRange boundary, tally unique signers.
	result := make(map[common.Address]uint64)
	for blockNum, blkHash := range mapBlkHash {
		if blockNum%common.MergeSignRange != 0 {
			continue
		}
		seen := make(map[common.Address]bool)
		for _, addr := range sigData[blkHash] {
			if !seen[addr] {
				seen[addr] = true
				result[addr]++
			}
		}
	}
	return result, nil
}
