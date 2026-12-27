package engine_v2_tests

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	"github.com/XinFinOrg/XDPoSChain/internal/testshort"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

type maskingChainReader struct {
	consensus.ChainReader
	maskedHash   common.Hash
	maskedNumber uint64
}

func (m *maskingChainReader) GetHeader(hash common.Hash, number uint64) *types.Header {
	if hash == m.maskedHash && number == m.maskedNumber {
		return nil
	}
	return m.ChainReader.GetHeader(hash, number)
}

// TestShouldVerifyBlock tests should verify block.
func TestShouldVerifyBlock(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// Block 901 is the first v2 block with round of 1
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 910, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	// Happy path
	happyPathHeader := blockchain.GetBlockByNumber(901).Header()
	err = adaptor.VerifyHeader(blockchain, happyPathHeader, true)
	assert.Nil(t, err)

	// Unhappy path

	// Verify non-epoch switch block
	err = adaptor.VerifyHeader(blockchain, blockchain.GetBlockByNumber(902).Header(), true)
	assert.Nil(t, err)

	nonEpochSwitchWithValidators := blockchain.GetBlockByNumber(902).Header()
	nonEpochSwitchWithValidators.Validators = acc1Addr.Bytes()
	err = adaptor.VerifyHeader(blockchain, nonEpochSwitchWithValidators, true)
	assert.Equal(t, utils.ErrInvalidFieldInNonEpochSwitch, err)

	noValidatorBlock := blockchain.GetBlockByNumber(902).Header()
	noValidatorBlock.Validator = []byte{}
	err = adaptor.VerifyHeader(blockchain, noValidatorBlock, true)
	assert.Equal(t, consensus.ErrNoValidatorSignatureV2, err)

	blockFromFuture := blockchain.GetBlockByNumber(902).Header()
	blockFromFuture.Time = uint64(time.Now().Unix() + 10000)
	err = adaptor.VerifyHeader(blockchain, blockFromFuture, true)
	assert.Equal(t, consensus.ErrFutureBlock, err)

	invalidQcBlock := blockchain.GetBlockByNumber(902).Header()
	invalidQcBlock.Extra = []byte{2}
	err = adaptor.VerifyHeader(blockchain, invalidQcBlock, true)
	assert.Equal(t, utils.ErrInvalidV2Extra, err)

	// Epoch switch
	invalidAuthNonceBlock := blockchain.GetBlockByNumber(901).Header()
	invalidAuthNonceBlock.Nonce = types.BlockNonce{123}
	err = adaptor.VerifyHeader(blockchain, invalidAuthNonceBlock, true)
	assert.Equal(t, utils.ErrInvalidVote, err)

	emptyValidatorsBlock := blockchain.GetBlockByNumber(901).Header()
	emptyValidatorsBlock.Validators = []byte{}
	err = adaptor.VerifyHeader(blockchain, emptyValidatorsBlock, true)
	assert.Equal(t, utils.ErrEmptyEpochSwitchValidators, err)

	invalidValidatorsSignerBlock := blockchain.GetBlockByNumber(901).Header()
	invalidValidatorsSignerBlock.Validators = []byte{123}
	err = adaptor.VerifyHeader(blockchain, invalidValidatorsSignerBlock, true)
	assert.Equal(t, utils.ErrInvalidCheckpointSigners, err)

	// non-epoch switch
	invalidValidatorsExistBlock := blockchain.GetBlockByNumber(902).Header()
	invalidValidatorsExistBlock.Validators = []byte{123}
	err = adaptor.VerifyHeader(blockchain, invalidValidatorsExistBlock, true)
	assert.Equal(t, utils.ErrInvalidFieldInNonEpochSwitch, err)

	invalidPenaltiesExistBlock := blockchain.GetBlockByNumber(902).Header()
	invalidPenaltiesExistBlock.Penalties = common.Hex2BytesFixed("123131231", 20)
	err = adaptor.VerifyHeader(blockchain, invalidPenaltiesExistBlock, true)
	assert.Equal(t, utils.ErrInvalidFieldInNonEpochSwitch, err)

	merkleRoot := "35999dded35e8db12de7e6c1471eb9670c162eec616ecebbaf4fddd4676fb123"
	parentNotExistBlock := blockchain.GetBlockByNumber(901).Header()
	parentNotExistBlock.ParentHash = common.HexToHash(merkleRoot)
	err = adaptor.VerifyHeader(blockchain, parentNotExistBlock, true)
	assert.Equal(t, consensus.ErrUnknownAncestor, err)

	block901 := blockchain.GetBlockByNumber(901).Header()
	tooFastMinedBlock := blockchain.GetBlockByNumber(902).Header()
	tooFastMinedBlock.Time = block901.Time - 10
	err = adaptor.VerifyHeader(blockchain, tooFastMinedBlock, true)
	assert.Equal(t, utils.ErrInvalidTimestamp, err)

	invalidDifficultyBlock := blockchain.GetBlockByNumber(902).Header()
	invalidDifficultyBlock.Difficulty = big.NewInt(2)
	err = adaptor.VerifyHeader(blockchain, invalidDifficultyBlock, true)
	assert.Equal(t, utils.ErrInvalidDifficulty, err)

	// Create an invalid QC round
	proposedBlockInfo := &types.BlockInfo{
		Hash:   blockchain.GetBlockByNumber(902).Hash(),
		Round:  types.Round(2),
		Number: blockchain.GetBlockByNumber(902).Number(),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: proposedBlockInfo,
		GapNumber:         450,
	}
	// Genrate QC
	signedHash, err := signFn(accounts.Account{Address: signer}, types.VoteSigHash(voteForSign).Bytes())
	if err != nil {
		panic(fmt.Errorf("error generate QC by creating signedHash: %v", err))
	}
	// Sign from acc 1, 2, 3
	acc1SignedHash := SignHashByPK(acc1Key, types.VoteSigHash(voteForSign).Bytes())
	acc2SignedHash := SignHashByPK(acc2Key, types.VoteSigHash(voteForSign).Bytes())
	acc3SignedHash := SignHashByPK(acc3Key, types.VoteSigHash(voteForSign).Bytes())
	var signatures []types.Signature
	signatures = append(signatures, signedHash, acc1SignedHash, acc2SignedHash, acc3SignedHash)
	quorumCert := &types.QuorumCert{
		ProposedBlockInfo: proposedBlockInfo,
		Signatures:        signatures,
		GapNumber:         450,
	}

	extra := types.ExtraFields_v2{
		Round:      types.Round(2),
		QuorumCert: quorumCert,
	}
	extraInBytes, err := extra.EncodeToBytes()
	if err != nil {
		panic(fmt.Errorf("error encode extra into bytes: %v", err))
	}

	invalidRoundBlock := blockchain.GetBlockByNumber(902).Header()
	invalidRoundBlock.Extra = extraInBytes
	err = adaptor.VerifyHeader(blockchain, invalidRoundBlock, true)
	assert.Equal(t, utils.ErrRoundInvalid, err)

	// Not valid validator
	coinbaseValidatorMismatchBlock := blockchain.GetBlockByNumber(902).Header()
	notQualifiedSigner, notQualifiedSignFn, err := getSignerAndSignFn(voterKey)
	assert.Nil(t, err)
	sealHeader(blockchain, coinbaseValidatorMismatchBlock, notQualifiedSigner, notQualifiedSignFn)
	err = adaptor.VerifyHeader(blockchain, coinbaseValidatorMismatchBlock, true)
	assert.Equal(t, utils.ErrCoinbaseAndValidatorMismatch, err)

	// Make the validators not legit by adding something to the validator
	validatorsNotLegit := blockchain.GetBlockByNumber(901).Header()
	validatorsNotLegit.Validators = append(validatorsNotLegit.Validators, acc1Addr[:]...)
	err = adaptor.VerifyHeader(blockchain, validatorsNotLegit, true)
	assert.Equal(t, utils.ErrValidatorsNotLegit, err)

	// Make the penalties not legit by adding something to the penalty
	penaltiesNotLegit := blockchain.GetBlockByNumber(901).Header()
	penaltiesNotLegit.Penalties = append(penaltiesNotLegit.Penalties, acc1Addr[:]...)
	err = adaptor.VerifyHeader(blockchain, penaltiesNotLegit, true)
	assert.Equal(t, utils.ErrPenaltiesNotLegit, err)
}

// TestConfigSwitchOnDifferentCertThreshold tests config switch on different cert threshold.
func TestConfigSwitchOnDifferentCertThreshold(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// Block 901 is the first v2 block with round of 1
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 915, &config, nil)

	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	// Genrate 911 QC
	proposedBlockInfo := &types.BlockInfo{
		Hash:   blockchain.GetBlockByNumber(911).Hash(),
		Round:  types.Round(11),
		Number: blockchain.GetBlockByNumber(911).Number(),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: proposedBlockInfo,
		GapNumber:         450,
	}

	// Sign from acc 1, 2, 3
	acc1SignedHash := SignHashByPK(acc1Key, types.VoteSigHash(voteForSign).Bytes())
	acc2SignedHash := SignHashByPK(acc2Key, types.VoteSigHash(voteForSign).Bytes())
	acc3SignedHash := SignHashByPK(acc3Key, types.VoteSigHash(voteForSign).Bytes())
	var signaturesFirst []types.Signature
	signaturesFirst = append(signaturesFirst, acc1SignedHash, acc2SignedHash, acc3SignedHash)
	quorumCert := &types.QuorumCert{
		ProposedBlockInfo: proposedBlockInfo,
		Signatures:        signaturesFirst,
		GapNumber:         450,
	}

	extra := types.ExtraFields_v2{
		Round:      types.Round(12),
		QuorumCert: quorumCert,
	}
	extraInBytes, _ := extra.EncodeToBytes()

	// after 910 require 4 signs, but we only give 3 signs
	block912 := blockchain.GetBlockByNumber(912).Header()
	block912.Extra = extraInBytes
	err = adaptor.VerifyHeader(blockchain, block912, true)

	assert.Equal(t, utils.ErrInvalidQCSignatures, err)

	// Make we verification process use the corresponding config
	// Genrate 910 QC
	proposedBlockInfo = &types.BlockInfo{
		Hash:   blockchain.GetBlockByNumber(910).Hash(),
		Round:  types.Round(10),
		Number: blockchain.GetBlockByNumber(910).Number(),
	}
	voteForSign = &types.VoteForSign{
		ProposedBlockInfo: proposedBlockInfo,
		GapNumber:         450,
	}

	// Sign from acc 1, 2, 3
	acc1SignedHash = SignHashByPK(acc1Key, types.VoteSigHash(voteForSign).Bytes())
	acc2SignedHash = SignHashByPK(acc2Key, types.VoteSigHash(voteForSign).Bytes())
	acc3SignedHash = SignHashByPK(acc3Key, types.VoteSigHash(voteForSign).Bytes())
	voteSignedHash := SignHashByPK(voterKey, types.VoteSigHash(voteForSign).Bytes())

	var signaturesThr []types.Signature
	signaturesThr = append(signaturesThr, acc1SignedHash, acc2SignedHash, acc3SignedHash, voteSignedHash)
	quorumCert = &types.QuorumCert{
		ProposedBlockInfo: proposedBlockInfo,
		Signatures:        signaturesThr,
		GapNumber:         450,
	}

	extra = types.ExtraFields_v2{
		Round:      types.Round(11),
		QuorumCert: quorumCert,
	}
	extraInBytes, _ = extra.EncodeToBytes()

	// QC contains 910, so it requires 3 signatures, not use block number to determine which config to use
	block911 := blockchain.GetBlockByNumber(911).Header()
	block911.Extra = extraInBytes
	err = adaptor.VerifyHeader(blockchain, block911, true)

	// error ErrValidatorNotWithinMasternodes means verifyQC is passed and move to next verification process
	assert.Equal(t, utils.ErrValidatorNotWithinMasternodes, err)
}

/*
 1. Insert 20 masternode before gap block
 2. Prepare 20 masternode block header with round 9000
 3. verify this header while node is on round 899,
    This is to simulate node is syncing from remote during config switch
*/
// TestConfigSwitchOnDifferentMasternodeCount tests config switch on different masternode count.
func TestConfigSwitchOnDifferentMasternodeCount(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// Block 901 is the first v2 block with round of 1
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, int(config.XDPoS.Epoch)*2, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	x := adaptor.EngineV2

	// Generate round 900 header, num 1800
	header1800 := blockchain.GetBlockByNumber(1800).Header()

	snap, err := x.GetSnapshot(blockchain, currentBlock.Header())
	assert.Nil(t, err)
	assert.Equal(t, len(snap.NextEpochCandidates), 20)
	header1800.Validators = []byte{}
	for i := 0; i < 20; i++ {
		header1800.Validators = append(header1800.Validators, snap.NextEpochCandidates[i].Bytes()...)
	}

	round, err := x.GetRoundNumber(header1800)
	assert.Nil(t, err)
	assert.Equal(t, round, types.Round(900))

	adaptor.EngineV2.SetNewRoundFaker(blockchain, 899, false)

	err = adaptor.VerifyHeader(blockchain, header1800, true)

	// error ErrValidatorNotWithinMasternodes means verifyQC is passed and move to next verification process
	assert.Equal(t, utils.ErrValidatorNotWithinMasternodes, err)
}

// TestConfigSwitchOnDifferentMindPeriod tests config switch on different mind period.
func TestConfigSwitchOnDifferentMindPeriod(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// Block 901 is the first v2 block with round of 1
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 915, &config, nil)

	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	// Genrate 911 QC
	proposedBlockInfo := &types.BlockInfo{
		Hash:   blockchain.GetBlockByNumber(911).Hash(),
		Round:  types.Round(11),
		Number: blockchain.GetBlockByNumber(911).Number(),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: proposedBlockInfo,
		GapNumber:         450,
	}

	// Sign from acc 1, 2, 3
	acc1SignedHash := SignHashByPK(acc1Key, types.VoteSigHash(voteForSign).Bytes())
	acc2SignedHash := SignHashByPK(acc2Key, types.VoteSigHash(voteForSign).Bytes())
	acc3SignedHash := SignHashByPK(acc3Key, types.VoteSigHash(voteForSign).Bytes())
	var signaturesFirst []types.Signature
	signaturesFirst = append(signaturesFirst, acc1SignedHash, acc2SignedHash, acc3SignedHash)
	quorumCert := &types.QuorumCert{
		ProposedBlockInfo: proposedBlockInfo,
		Signatures:        signaturesFirst,
		GapNumber:         450,
	}

	extra := types.ExtraFields_v2{
		Round:      types.Round(12),
		QuorumCert: quorumCert,
	}
	extraInBytes, _ := extra.EncodeToBytes()

	// after 910 require 5 signs, but we only give 3 signs
	block911 := blockchain.GetBlockByNumber(911).Header()
	block911.Extra = extraInBytes
	// 1s is the previous config's period; round 12 requires the switched-to 2s.
	block911.Time = blockchain.GetBlockByNumber(910).Time() + 1
	err = adaptor.VerifyHeader(blockchain, block911, true)

	assert.Equal(t, utils.ErrInvalidTimestamp, err)
}

// TestShouldFailIfNotEnoughQCSignatures tests should fail if not enough qc signatures.
func TestShouldFailIfNotEnoughQCSignatures(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// Block 901 is the first v2 block with round of 1
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 902, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	parentBlock := blockchain.GetBlockByNumber(901)
	proposedBlockInfo := &types.BlockInfo{
		Hash:   parentBlock.Hash(),
		Round:  types.Round(1),
		Number: parentBlock.Number(),
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: proposedBlockInfo,
		GapNumber:         450,
	}
	signedHash, err := signFn(accounts.Account{Address: signer}, types.VoteSigHash(voteForSign).Bytes())
	assert.Nil(t, err)
	var signatures []types.Signature
	// Duplicate the signatures
	signatures = append(signatures, signedHash, signedHash, signedHash, signedHash, signedHash, signedHash)
	quorumCert := &types.QuorumCert{
		ProposedBlockInfo: proposedBlockInfo,
		Signatures:        signatures,
		GapNumber:         450,
	}

	extra := types.ExtraFields_v2{
		Round:      types.Round(2),
		QuorumCert: quorumCert,
	}
	extraInBytes, err := extra.EncodeToBytes()
	if err != nil {
		panic(fmt.Errorf("error encode extra into bytes: %v", err))
	}
	headerWithDuplicatedSignatures := currentBlock.Header()
	headerWithDuplicatedSignatures.Extra = extraInBytes
	// Happy path
	err = adaptor.VerifyHeader(blockchain, headerWithDuplicatedSignatures, true)
	assert.Equal(t, utils.ErrInvalidQCSignatures, err)
}

// TestShouldVerifyHeaders tests should verify headers.
func TestShouldVerifyHeaders(t *testing.T) {
	t.Parallel()
	testshort.Skip(t)
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// Block 901 is the first v2 block with round of 1
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 910, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	// Happy path
	var happyPathHeaders []*types.Header
	happyPathHeaders = append(happyPathHeaders, blockchain.GetBlockByNumber(899).Header(), blockchain.GetBlockByNumber(900).Header(), blockchain.GetBlockByNumber(901).Header(), blockchain.GetBlockByNumber(902).Header())
	// Randomly set full verify
	var fullVerifies []bool
	fullVerifies = append(fullVerifies, false, true, true, false)
	_, results := adaptor.VerifyHeaders(blockchain, happyPathHeaders, fullVerifies)
	var verified []bool
	for {
		select {
		case result := <-results:
			if result != nil {
				panic("Error received while verifying headers")
			}
			verified = append(verified, true)
		case <-time.After(time.Duration(5) * time.Second): // It should be very fast to verify headers
			if len(verified) == len(happyPathHeaders) {
				return
			} else {
				panic("Suppose to have verified 3 block headers")
			}
		}
	}
}

// TestShouldVerifyHeadersEvenIfParentsNotYetWrittenIntoDB tests should verify headers even if parents not yet written into db.
func TestShouldVerifyHeadersEvenIfParentsNotYetWrittenIntoDB(t *testing.T) {
	t.Parallel()
	testshort.Skip(t)
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// Block 901 is the first v2 block with round of 1
	blockchain, _, block910, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 910, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	var headersTobeVerified []*types.Header

	// Create block 911 but don't write into DB
	blockNumber := 911
	roundNumber := int64(blockNumber) - config.XDPoS.V2.SwitchBlock.Int64()
	block911 := CreateBlock(blockchain, blockchain.Config(), block910, blockNumber, roundNumber, signer.Hex(), signer, signFn, nil, nil, "")

	// Create block 912 and not write into DB as well
	blockNumber = 912
	roundNumber = int64(blockNumber) - config.XDPoS.V2.SwitchBlock.Int64()
	block912 := CreateBlock(blockchain, blockchain.Config(), block911, blockNumber, roundNumber, signer.Hex(), signer, signFn, nil, nil, "")

	headersTobeVerified = append(headersTobeVerified, block910.Header(), block911.Header(), block912.Header())
	// Randomly set full verify
	var fullVerifies []bool
	fullVerifies = append(fullVerifies, true, true, true)
	_, results := adaptor.VerifyHeaders(blockchain, headersTobeVerified, fullVerifies)

	var verified []bool
	for {
		select {
		case result := <-results:
			if result != nil {
				panic("Error received while verifying headers")
			}
			verified = append(verified, true)
		case <-time.After(time.Duration(5) * time.Second): // It should be very fast to verify headers
			if len(verified) == len(headersTobeVerified) {
				return
			} else {
				panic("Suppose to have verified 3 block headers")
			}
		}
	}
}

// TestShouldVerifyMixedHeadersWhenParentLookupByHashIsMasked tests should verify mixed headers when parent lookup by hash is masked.
func TestShouldVerifyMixedHeadersWhenParentLookupByHashIsMasked(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)

	var config params.ChainConfig
	err = json.Unmarshal(b, &config)
	assert.Nil(t, err)

	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 910, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	// Build a mixed v1/v2 input where the first v2 header (901) depends on v1 parent (900).
	headers := []*types.Header{
		blockchain.GetBlockByNumber(900).Header(),
		blockchain.GetBlockByNumber(901).Header(),
	}
	fullVerifies := []bool{true, true}

	maskedChain := &maskingChainReader{
		ChainReader:  blockchain,
		maskedHash:   headers[0].Hash(),
		maskedNumber: headers[0].Number.Uint64(),
	}

	_, results := adaptor.VerifyHeaders(maskedChain, headers, fullVerifies)
	for i := 0; i < len(headers); i++ {
		select {
		case result := <-results:
			assert.Nil(t, result)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for verify result %d", i)
		}
	}
}

// TestShouldVerifyPureV2EpochSwitchHeadersEvenIfParentNotYetWrittenIntoDB tests should verify pure v 2 epoch switch headers even if parent not yet written into db.
func TestShouldVerifyPureV2EpochSwitchHeadersEvenIfParentNotYetWrittenIntoDB(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)

	var config params.ChainConfig
	err = json.Unmarshal(b, &config)
	assert.Nil(t, err)

	// Build chain to 1798, then construct 1799->1800 in-memory only.
	// 1800 is a v2 epoch-switch block and triggers HookPenalty via calcMasternodes.
	blockchain, _, block1798, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 1798, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	// Probe HookPenalty parent lookup behavior deterministically.
	adaptor.EngineV2.HookPenalty = func(chain consensus.ChainReader, number *big.Int, parentHash common.Hash, candidates []common.Address) ([]common.Address, error) {
		parentNumber := number.Uint64() - 1
		if parent := chain.GetHeader(parentHash, parentNumber); parent == nil {
			return nil, consensus.ErrUnknownAncestor
		}
		return []common.Address{}, nil
	}

	block1799 := CreateBlock(
		blockchain,
		blockchain.Config(),
		block1798,
		1799,
		int64(1799)-config.XDPoS.V2.SwitchBlock.Int64(),
		signer.Hex(),
		signer,
		signFn,
		nil,
		nil,
		"",
	)
	block1800 := CreateBlock(
		blockchain,
		blockchain.Config(),
		block1799,
		1800,
		int64(1800)-config.XDPoS.V2.SwitchBlock.Int64(),
		signer.Hex(),
		signer,
		signFn,
		nil,
		nil,
		"",
	)

	headers := []*types.Header{block1799.Header(), block1800.Header()}
	fullVerifies := []bool{true, true}

	_, results := adaptor.VerifyHeaders(blockchain, headers, fullVerifies)
	for i := 0; i < len(headers); i++ {
		select {
		case result := <-results:
			if i == 0 {
				assert.Nil(t, result)
				continue
			}
			assert.Error(t, result)
			assert.NotEqual(t, consensus.ErrUnknownAncestor, result)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for verify result %d", i)
		}
	}
}

// TestVerifyHeadersDoesNotFabricateBatchBlocksForHookPenalty tests verify headers does not fabricate batch blocks for hook penalty.
func TestVerifyHeadersDoesNotFabricateBatchBlocksForHookPenalty(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)

	var config params.ChainConfig
	err = json.Unmarshal(b, &config)
	assert.Nil(t, err)

	blockchain, _, block1798, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 1798, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	originalHookPenalty := adaptor.EngineV2.HookPenalty
	t.Cleanup(func() {
		adaptor.EngineV2.HookPenalty = originalHookPenalty
	})
	expectedErr := errors.New("batch block body must not be fabricated")
	adaptor.EngineV2.HookPenalty = func(chain consensus.ChainReader, number *big.Int, parentHash common.Hash, candidates []common.Address) ([]common.Address, error) {
		parentNumber := number.Uint64() - 1
		parentBlock := chain.GetBlock(parentHash, parentNumber)
		if parentBlock != nil {
			return nil, expectedErr
		}
		if originalHookPenalty == nil {
			return []common.Address{}, nil
		}
		return originalHookPenalty(chain, number, parentHash, candidates)
	}

	block1799 := CreateBlock(
		blockchain,
		blockchain.Config(),
		block1798,
		1799,
		int64(1799)-config.XDPoS.V2.SwitchBlock.Int64(),
		signer.Hex(),
		signer,
		signFn,
		nil,
		nil,
		"",
	)
	block1800 := CreateBlock(
		blockchain,
		blockchain.Config(),
		block1799,
		1800,
		int64(1800)-config.XDPoS.V2.SwitchBlock.Int64(),
		signer.Hex(),
		signer,
		signFn,
		nil,
		nil,
		"",
	)

	headers := []*types.Header{block1799.Header(), block1800.Header()}
	fullVerifies := []bool{true, true}

	_, results := adaptor.VerifyHeaders(blockchain, headers, fullVerifies)
	for i := 0; i < len(headers); i++ {
		select {
		case result := <-results:
			if i == 0 {
				assert.Nil(t, result)
				continue
			}
			assert.False(t, errors.Is(result, expectedErr), "VerifyHeaders should not observe fabricated batch blocks")
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for verify result %d", i)
		}
	}
}

// TestFutureTimestampCheckPrecedesParentLookup pins the engine premise that the
// insertChain future-batch handling relies on: the timestamp check runs before
// the parent lookup, so a header whose parent is in the same batch and whose
// timestamp is in the future surfaces as ErrFutureBlock, never as
// ErrUnknownAncestor. If the checks are ever reordered, children of a future
// block stop being classified as future blocks and insertChain treats a valid
// delivery as an invalid chain, which makes the downloader drop the peer.
func TestFutureTimestampCheckPrecedesParentLookup(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// Block 901 is the first v2 block with round of 1
	blockchain, _, block910, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 910, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	// Build blocks 911 and 912 in memory only; neither is written into the DB.
	block911 := CreateBlock(
		blockchain,
		blockchain.Config(),
		block910,
		911,
		int64(911)-config.XDPoS.V2.SwitchBlock.Int64(),
		signer.Hex(),
		signer,
		signFn,
		nil,
		nil,
		"",
	)
	block912 := CreateBlock(
		blockchain,
		blockchain.Config(),
		block911,
		912,
		int64(912)-config.XDPoS.V2.SwitchBlock.Int64(),
		signer.Hex(),
		signer,
		signFn,
		nil,
		nil,
		"",
	)

	// Re-timestamp 912 into the future. The hash changes so the QC no longer
	// matches, which is fine: the timestamp check also precedes QC verification.
	futureHeader := block912.Header()
	futureHeader.Time = uint64(time.Now().Unix() + 10000)

	// Batch path: the parent (911) is in the same batch, so the parent lookup
	// can always succeed and must not mask the future classification.
	headers := []*types.Header{block911.Header(), futureHeader}
	fullVerifies := []bool{true, true}
	_, results := adaptor.VerifyHeaders(blockchain, headers, fullVerifies)
	for i := 0; i < len(headers); i++ {
		select {
		case result := <-results:
			if i == 0 {
				assert.Nil(t, result)
				continue
			}
			assert.Equal(t, consensus.ErrFutureBlock, result)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for verify result %d", i)
		}
	}

	// Single-header path: the parent (911) is neither in a batch nor in the DB,
	// so an engine that checks the parent before the timestamp would answer
	// ErrUnknownAncestor here instead of ErrFutureBlock.
	err = adaptor.VerifyHeader(blockchain, futureHeader, true)
	assert.Equal(t, consensus.ErrFutureBlock, err)
}

// TestVerifiedHeadersOnlyRemembersFullVerification pins what the verified-header cache may
// store: a header admitted by a reduced check has to stay uncached, because every caller that
// consults the cache treats a hit as a pass and the cache does not record the level a header
// was checked at. For a non-epoch-switch block the v2 engine lowers the level for the
// future-timestamp check alone, so a header timestamped into the future is admitted by the
// reduced call and rejected by the full one - unless the reduced result was remembered, in
// which case the full call answers nil from the cache and the timestamp is never looked at.
func TestVerifiedHeadersOnlyRemembersFullVerification(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)

	var config params.ChainConfig
	err = json.Unmarshal(b, &config)
	assert.Nil(t, err)

	// Block 902 is a non-epoch-switch v2 block and the fixture writes it into the chain.
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 902, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)

	futureHeader := blockchain.GetBlockByNumber(902).Header()
	futureHeader.Time = uint64(time.Now().Unix() + 10000)
	// The header signature covers the timestamp, so the timestamped header has to be re-sealed
	// with the validator of its round; otherwise the reduced call would stop at the signature
	// and the cache decision under test would never be reached.
	validator, validatorSignFn := findSignerAndSignFn(blockchain, futureHeader, signer, signFn, &config)
	sealHeader(blockchain, futureHeader, validator, validatorSignFn)

	// The reduced call admits the header: the timestamp check is what the level selects.
	err = adaptor.VerifyHeader(blockchain, futureHeader, false)
	assert.Nil(t, err)

	// The full call has to run the timestamp check. nil here is what a cache entry left
	// behind by the reduced call looks like.
	err = adaptor.VerifyHeader(blockchain, futureHeader, true)
	assert.Equal(t, consensus.ErrFutureBlock, err)
}

// TestVerifyHeaderValidatorOrderFork checks the TIPValidatorOrder gate on the
// epoch-switch header at block 901. A reversed validator list, resealed by the
// leader, passes below the fork and is rejected from it on; the honest order
// passes at the fork. The timestamp bump gives each header a new hash, so it is
// not answered from the engine's verified-header cache.
func TestVerifyHeaderValidatorOrderFork(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		forkBlock *big.Int
		reorder   bool
		want      error
	}{
		{name: "fork not scheduled", forkBlock: nil, reorder: true, want: nil},
		{name: "header below the fork", forkBlock: big.NewInt(902), reorder: true, want: nil},
		{name: "header at the fork", forkBlock: big.NewInt(901), reorder: true, want: utils.ErrValidatorsNotLegit},
		{name: "honest order at the fork", forkBlock: big.NewInt(901), reorder: false, want: nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			b, err := json.Marshal(params.TestXDPoSMockChainConfig)
			assert.Nil(t, err)
			var config params.ChainConfig
			assert.Nil(t, json.Unmarshal(b, &config))
			config.TIPValidatorOrderBlock = test.forkBlock

			// Block 901 is the first v2 block and an epoch switch.
			blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 910, &config, nil)
			adaptor := blockchain.Engine().(*XDPoS.XDPoS)

			header := blockchain.GetBlockByNumber(901).Header()
			if test.reorder {
				validators := common.ExtractAddressFromBytes(header.Validators)
				if len(validators) < 2 {
					t.Fatal("epoch-switch header needs at least two validators")
				}
				reversed := slices.Clone(validators)
				slices.Reverse(reversed)
				if slices.Equal(reversed, validators) {
					t.Fatal("reversing the validator list must change its order")
				}
				packed := make([]byte, 0, len(reversed)*common.AddressLength)
				for _, v := range reversed {
					packed = append(packed, v[:]...)
				}
				header.Validators = packed
			}
			header.Time++
			leader, leaderSignFn := findSignerAndSignFn(blockchain, header, signer, signFn, &config)
			sealHeader(blockchain, header, leader, leaderSignFn)

			assert.Equal(t, test.want, adaptor.VerifyHeader(blockchain, header, true))
		})
	}
}

// TestVerifyFastSyncEpochSwitch checks the full check fast sync runs on the epoch switches
// below its pivot. A permuted validator list at the fork, resealed by the leader, is
// rejected as full verification rejects it; the honest order passes. A header that is not
// an epoch switch is left alone: the future timestamp below would fail a full check, so
// its nil answer shows the method did not run one.
func TestVerifyFastSyncEpochSwitch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		number     uint64
		reorder    bool
		future     bool
		wantSwitch bool
		want       error
	}{
		{name: "permuted epoch switch", number: 901, reorder: true, wantSwitch: true, want: utils.ErrValidatorsNotLegit},
		{name: "honest epoch switch", number: 901, wantSwitch: true, want: nil},
		{name: "not an epoch switch", number: 902, future: true, wantSwitch: false, want: nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			b, err := json.Marshal(params.TestXDPoSMockChainConfig)
			assert.Nil(t, err)
			var config params.ChainConfig
			assert.Nil(t, json.Unmarshal(b, &config))
			config.TIPValidatorOrderBlock = big.NewInt(901)

			blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 910, &config, nil)

			header := blockchain.GetBlockByNumber(test.number).Header()
			if test.reorder {
				validators := common.ExtractAddressFromBytes(header.Validators)
				reversed := slices.Clone(validators)
				slices.Reverse(reversed)
				if slices.Equal(reversed, validators) {
					t.Fatal("reversing the validator list must change its order")
				}
				packed := make([]byte, 0, len(reversed)*common.AddressLength)
				for _, v := range reversed {
					packed = append(packed, v[:]...)
				}
				header.Validators = packed
			}
			if test.future {
				header.Time = uint64(time.Now().Unix() + 10000)
			} else {
				// A new hash keeps the header out of the engine's verified-header cache.
				header.Time++
			}
			leader, leaderSignFn := findSignerAndSignFn(blockchain, header, signer, signFn, &config)
			sealHeader(blockchain, header, leader, leaderSignFn)

			isSwitch, err := blockchain.VerifyFastSyncEpochSwitch(header)
			assert.Equal(t, test.wantSwitch, isSwitch)
			assert.Equal(t, test.want, err)
			// A verdict on the header blames the peer that served it.
			assert.False(t, core.IsLocalInsertError(err))
		})
	}
}

// regularEpochSwitch uses block 1800 because the first epoch switch, 901, takes its list straight
// from the snapshot. Block 1800 goes through HookPenalty and the penalty comparison, as the epoch
// switches of a running network do.
func regularEpochSwitch(t *testing.T) (blockchain *core.BlockChain, header *types.Header, seal func()) {
	t.Helper()
	return epochSwitchAt(t, 1800, nil)
}

// epochSwitchAt returns a chain with the consensus hooks attached and an honest header for its
// epoch switch block number. A nil tipUpgradePenalty leaves the TIPUpgradePenalty fork off. seal
// signs the header after a test changed it, under a new hash that keeps it out of the engine's
// verified-header cache.
//
// The leader of an epoch switch is derived[round % Epoch % len], and at the first round of an
// epoch that is one of the fixture's placeholder candidates, which has no key. An epoch switch
// only needs its round to cross the epoch boundary, so the header moves to the round whose leader
// is the first keyed masternode of the derived list, which then seals it.
func epochSwitchAt(t *testing.T, number uint64, tipUpgradePenalty *big.Int) (blockchain *core.BlockChain, header *types.Header, seal func()) {
	t.Helper()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	var config params.ChainConfig
	assert.Nil(t, json.Unmarshal(b, &config))
	config.TIPValidatorOrderBlock = big.NewInt(901)

	blockchain, _, _, _, _, _ = PrepareXDCTestBlockChainForV2Engine(t, int(number)+5, &config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	chainConfig := blockchain.Config()
	chainConfig.TIPUpgradePenaltyBlock = tipUpgradePenalty
	hooks.AttachConsensusV2Hooks(adaptor, blockchain, chainConfig)

	header = blockchain.GetBlockByNumber(number).Header()
	var extra types.ExtraFields_v2
	assert.Nil(t, utils.DecodeBytesExtraFields(header.Extra, &extra))

	// Derive the list the way the engine does: the gap snapshot's candidates, less
	// the penalties, cut to the round's maximum.
	snap, err := adaptor.EngineV2.GetSnapshot(blockchain, header)
	assert.Nil(t, err)
	penalties, err := adaptor.EngineV2.HookPenalty(blockchain, header.Number, header.ParentHash, snap.NextEpochCandidates)
	assert.Nil(t, err)
	if len(penalties) == 0 {
		t.Fatalf("the fixture must penalise a masternode at block %d, or the penalty path goes untested", number)
	}
	masternodes := common.RemoveItemFromArray(snap.NextEpochCandidates, penalties)
	if maxMasternodes := chainConfig.XDPoS.V2.Config(uint64(extra.Round)).MaxMasternodes; len(masternodes) > maxMasternodes {
		masternodes = masternodes[:maxMasternodes]
	}
	if len(masternodes) < 2 {
		t.Fatal("the derived list needs at least two masternodes to be reordered")
	}

	leaderIndex, leader, leaderSignFn := keyedMasternode(t, masternodes)
	epochStart := uint64(extra.Round) - uint64(extra.Round)%chainConfig.XDPoS.Epoch
	extra.Round = types.Round(epochStart + uint64(leaderIndex))
	header.Extra, err = extra.EncodeToBytes()
	assert.Nil(t, err)
	isSwitch, _, err := adaptor.IsEpochSwitch(header)
	assert.Nil(t, err)
	if !isSwitch {
		t.Fatalf("block %d at round %d must still be an epoch switch", number, extra.Round)
	}
	header.Validators = packAddresses(masternodes)
	header.Penalties = packAddresses(penalties)
	header.Coinbase = leader

	seal = func() {
		header.Time++
		sealHeader(blockchain, header, leader, leaderSignFn)
	}
	seal()
	return blockchain, header, seal
}

func TestVerifyFastSyncRegularEpochSwitch(t *testing.T) {
	t.Parallel()
	blockchain, header, seal := regularEpochSwitch(t)

	isSwitch, err := blockchain.VerifyFastSyncEpochSwitch(header)
	assert.True(t, isSwitch)
	assert.Nil(t, err)

	validators := common.ExtractAddressFromBytes(header.Validators)
	slices.Reverse(validators)
	header.Validators = packAddresses(validators)
	seal()
	isSwitch, err = blockchain.VerifyFastSyncEpochSwitch(header)
	assert.True(t, isSwitch)
	assert.Equal(t, utils.ErrValidatorsNotLegit, err)
	assert.False(t, core.IsLocalInsertError(err))
}

// TestVerifyFastSyncEpochSwitchOffCanonical checks an honest epoch switch while another branch
// holds the canonical index at its gap block. The list has to come from the snapshot of the
// header's own gap block, whether or not the other one has a snapshot.
func TestVerifyFastSyncEpochSwitchOffCanonical(t *testing.T) {
	t.Parallel()
	blockchain, header, seal := regularEpochSwitch(t)
	db := blockchain.ChainDb()

	rival := types.CopyHeader(blockchain.GetHeaderByNumber(1350))
	rival.Time++
	rawdb.WriteHeader(db, rival)
	rawdb.WriteCanonicalHash(db, rival.Hash(), 1350)
	if have := blockchain.GetHeaderByNumber(1350); have.Hash() != rival.Hash() {
		t.Fatalf("canonical block 1350 = %x, want the other branch's %x", have.Hash(), rival.Hash())
	}
	_, err := blockchain.VerifyFastSyncEpochSwitch(header)
	assert.Nil(t, err, "no snapshot for the canonical gap block")

	reversed := common.ExtractAddressFromBytes(header.Validators)
	slices.Reverse(reversed)
	assert.Nil(t, engine_v2.StoreSnapshot(engine_v2.NewSnapshot(1350, rival.Hash(), reversed), db))
	seal()
	_, err = blockchain.VerifyFastSyncEpochSwitch(header)
	assert.Nil(t, err, "other candidates in the snapshot of the canonical gap block")
}

// keyedMasternode returns the first masternode of the list whose key the fixture holds, with
// its index and sign function.
func keyedMasternode(t *testing.T, masternodes []common.Address) (int, common.Address, func(accounts.Account, []byte) ([]byte, error)) {
	t.Helper()
	for i, addr := range masternodes {
		for _, key := range []*ecdsa.PrivateKey{acc1Key, acc2Key, acc3Key, voterKey} {
			keyAddr, signFn, err := getSignerAndSignFn(key)
			assert.Nil(t, err)
			if keyAddr == addr {
				return i, addr, signFn
			}
		}
	}
	t.Fatal("the derived list holds no masternode with a fixture key")
	return 0, common.Address{}, nil
}

func packAddresses(addrs []common.Address) []byte {
	packed := make([]byte, 0, len(addrs)*common.AddressLength)
	for _, addr := range addrs {
		packed = append(packed, addr[:]...)
	}
	return packed
}

// TestVerifyFastSyncEpochSwitchLocalConditions checks that VerifyFastSyncEpochSwitch reports
// what says nothing about the header as a local condition, so fast sync keeps the peer that
// served it.
func TestVerifyFastSyncEpochSwitchLocalConditions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(blockchain *core.BlockChain, header *types.Header)
		want  error
	}{
		{
			// The full check tests the clock and the reduced one does not.
			name: "timestamp ahead of the clock",
			setup: func(blockchain *core.BlockChain, header *types.Header) {
				header.Time = uint64(time.Now().Unix() + 10000)
			},
			want: core.ErrLocalInsertAheadOfClock,
		},
		{
			// The penalty hook reads the signing transactions of block 1500.
			name: "missing penalty body",
			setup: func(blockchain *core.BlockChain, header *types.Header) {
				rawdb.DeleteBody(blockchain.ChainDb(), blockchain.GetHeaderByNumber(1500).Hash(), 1500)
			},
			want: core.ErrLocalInsertCondition,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			blockchain, header, seal := regularEpochSwitch(t)
			test.setup(blockchain, header)
			seal()

			isSwitch, err := blockchain.VerifyFastSyncEpochSwitch(header)
			assert.True(t, isSwitch)
			assert.ErrorIs(t, err, test.want)
			assert.True(t, core.IsLocalInsertError(err), "want a local condition, have %v", err)
		})
	}
}

// TestVerifyFastSyncEpochSwitchMissingHistory checks block 3600, whose penalties count those of
// the two epochs before it, on a node that lost a header in the older one. The fixture derives the
// same list with and without that history, so nothing but the failed lookup can fail the check. A
// retry has to fail as well: the engine answers for a header it once passed without checking it.
func TestVerifyFastSyncEpochSwitchMissingHistory(t *testing.T) {
	t.Parallel()
	blockchain, header, _ := epochSwitchAt(t, 3600, new(big.Int))
	db := blockchain.ChainDb()

	lost := blockchain.GetHeader(blockchain.GetCanonicalHash(2000), 2000)
	rawdb.DeleteHeader(db, lost.Hash(), 2000)
	for _, attempt := range []string{"first check", "retry"} {
		_, err := blockchain.VerifyFastSyncEpochSwitch(header)
		assert.ErrorIs(t, err, consensus.ErrMissingHistoryBlock, attempt)
		assert.True(t, core.IsLocalInsertError(err), attempt)
	}

	rawdb.WriteHeader(db, lost)
	isSwitch, err := blockchain.VerifyFastSyncEpochSwitch(header)
	assert.True(t, isSwitch)
	assert.Nil(t, err, "the header is honest once the history is complete")
}
