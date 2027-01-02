package engine_v2_tests

import (
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/bft"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

func TestSyncInfoShouldSuccessfullyUpdateByQC(t *testing.T) {
	t.Parallel()
	// Block 901 is the first v2 block with starting round of 0
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	// Gap 450 has a snapshot at head 905, so the unsigned certificate fails at
	// the threshold check instead of being dropped as an unreadable gap.
	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert: extraField.QuorumCert,
		HighestTimeoutCert: &types.TimeoutCert{
			Round:      types.Round(2),
			Signatures: []types.Signature{},
			GapNumber:  450,
		},
	}

	err = engineV2.SyncInfoHandler(blockchain, syncInfoMsg)
	assert.ErrorIs(t, err, utils.ErrInvalidTCSignatures)
	round, _, highestQuorumCert, _, _, highestCommitBlock := engineV2.GetPropertiesFaker()
	// QC is parent block's qc, which is pointing at round 4, hence 4 + 1 = 5
	assert.Equal(t, types.Round(5), round)
	assert.Equal(t, extraField.QuorumCert, highestQuorumCert)
	assert.Equal(t, types.Round(2), highestCommitBlock.Round)
	assert.Equal(t, big.NewInt(902), highestCommitBlock.Number)
}

func TestSyncInfoShouldSuccessfullyUpdateByTC(t *testing.T) {
	t.Parallel()
	// Block 901 is the first v2 block with starting round of 0
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	// Sign the certificate with the epoch's masternodes so the handler can verify it
	timeoutForSign := &types.TimeoutForSign{
		Round:     types.Round(900),
		GapNumber: 450,
	}
	highestTC := &types.TimeoutCert{
		Round: timeoutForSign.Round,
		Signatures: []types.Signature{
			SignHashByPK(acc1Key, types.TimeoutSigHash(timeoutForSign).Bytes()),
			SignHashByPK(acc2Key, types.TimeoutSigHash(timeoutForSign).Bytes()),
			SignHashByPK(acc3Key, types.TimeoutSigHash(timeoutForSign).Bytes()),
			SignHashByPK(voterKey, types.TimeoutSigHash(timeoutForSign).Bytes()),
		},
		GapNumber: timeoutForSign.GapNumber,
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  extraField.QuorumCert,
		HighestTimeoutCert: highestTC,
	}

	err = engineV2.SyncInfoHandler(blockchain, syncInfoMsg)
	if err != nil {
		t.Fatal(err)
	}
	round, _, highestQuorumCert, _, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(901), round)
	assert.Equal(t, extraField.QuorumCert, highestQuorumCert)
}

func TestSkipVerifySyncInfoIfBothQcTcNotQualified(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Make the Highest QC in syncInfo point to an old block to simulate it's no longer qualified
	parentBlock := blockchain.GetBlockByNumber(903)
	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(parentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	highestTC := &types.TimeoutCert{
		Round:      types.Round(5),
		Signatures: []types.Signature{},
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  extraField.QuorumCert,
		HighestTimeoutCert: highestTC,
	}

	engineV2.SetPropertiesFaker(syncInfoMsg.HighestQuorumCert, syncInfoMsg.HighestTimeoutCert)

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.False(t, verified)
	assert.Nil(t, err)
}

// A node that has never formed a TC holds the bootstrap TC (round 0, no signatures) and
// puts it into every syncInfo it sends. The QC in such a message is the only way for a
// node that missed a QC to catch up, so the placeholder TC must not invalidate it.
func TestVerifySyncInfoWithNewerQCAndBootstrapTC(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// The incoming syncInfo carries the newer QC, taken from the chain head.
	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	// Our node sits on an older QC and has never seen a TC, exactly like a node whose
	// votes fell short of the threshold at network start.
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	bootstrapTC := &types.TimeoutCert{
		Round:      types.Round(0),
		Signatures: []types.Signature{},
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, bootstrapTC)

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: bootstrapTC,
	}

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.Nil(t, err, "the bootstrap TC must not invalidate a syncInfo whose QC is newer and valid")
	assert.True(t, verified)
}

// A gap block this node cannot resolve (gap 0 has no snapshot) is a local
// condition, not a verdict on the certificate, so the certificate is dropped
// and the QC is still verified; a resolving gap is authenticated in full
// (TestVerifySyncInfoRejectsForgedTCCarryingSignatures).
func TestVerifySyncInfoDropsNonEmptyTCWhenGapUnavailable(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	// We already hold a newer TC than the one being sent to us.
	ourTC := &types.TimeoutCert{
		Round:      types.Round(5),
		Signatures: []types.Signature{},
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, ourTC)

	// A signed round-1 TC: not the placeholder, and gap 0 has no snapshot here
	staleTC := &types.TimeoutCert{
		Round:      types.Round(1),
		Signatures: []types.Signature{SignHashByPK(acc1Key, types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(1), GapNumber: 0}).Bytes())},
		GapNumber:  0,
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: staleTC,
	}

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.Nil(t, err, "a gap block this node cannot resolve must not invalidate the QC")
	assert.True(t, verified)
	assert.Equal(t, types.Round(0), syncInfoMsg.HighestTimeoutCert.Round, "the certificate must be removed from the message")
	assert.Empty(t, syncInfoMsg.HighestTimeoutCert.Signatures)
	assert.Zero(t, syncInfoMsg.HighestTimeoutCert.GapNumber)
}

func TestVerifySyncInfoIfTCRoundIsAtNextEpoch(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Make the Highest QC in syncInfo point to an old block to simulate it's no longer qualified
	parentBlock := blockchain.GetBlockByNumber(903)
	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(parentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	highestTC := &types.TimeoutCert{
		Round:      types.Round(899),
		Signatures: []types.Signature{},
	}

	timeoutForSign := &types.TimeoutForSign{
		Round:     types.Round(900),
		GapNumber: 450,
	}

	// Sign from acc 1, 2, 3 and voter
	acc1SignedHash := SignHashByPK(acc1Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	acc2SignedHash := SignHashByPK(acc2Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	acc3SignedHash := SignHashByPK(acc3Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	voterSignedHash := SignHashByPK(voterKey, types.TimeoutSigHash(timeoutForSign).Bytes())

	var signatures []types.Signature
	signatures = append(signatures, acc1SignedHash, acc2SignedHash, acc3SignedHash, voterSignedHash)

	syncInfoTC := &types.TimeoutCert{
		Round:      timeoutForSign.Round,
		Signatures: signatures,
		GapNumber:  timeoutForSign.GapNumber,
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  extraField.QuorumCert,
		HighestTimeoutCert: syncInfoTC,
	}

	engineV2.SetPropertiesFaker(syncInfoMsg.HighestQuorumCert, highestTC)

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.True(t, verified)
	assert.Nil(t, err)
}

func TestVerifySyncInfoIfTcUseDifferentEpoch(t *testing.T) {
	t.Parallel()
	config := params.TestXDPoSMockChainConfig
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 1349, config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	x := adaptor.EngineV2

	// Insert block 1350
	t.Logf("Inserting block with propose at 1350...")
	blockCoinbaseA := "0xaaa0000000000000000000000000000000001350"
	// NOTE: voterAddr never exist in the Masternode list, but all acc1,2,3 already does
	tx, err := voteTX(37117, 0, signer.String())
	if err != nil {
		t.Fatal(err)
	}
	//Get from block validator error message
	merkleRoot := "8a355a8636d1aae24d5a63df0318534e09110891d6ab7bf20587da64725083be"
	header := &types.Header{
		Root:       common.HexToHash(merkleRoot),
		Number:     big.NewInt(int64(1350)),
		ParentHash: currentBlock.Hash(),
		Coinbase:   common.HexToAddress(blockCoinbaseA),
	}

	header.Extra = generateV2Extra(450, currentBlock, signer, signFn, nil)

	parentBlock, err := createBlockFromHeader(blockchain, header, []*types.Transaction{tx}, signer, signFn, config)
	assert.Nil(t, err)
	err = blockchain.InsertBlock(parentBlock)
	assert.Nil(t, err)
	t.Logf("Inserting block from 1351 to 1799...")
	for i := 1351; i <= 1799; i++ {
		blockCoinbase := fmt.Sprintf("0xaaa000000000000000000000000000000000%4d", i)
		//Get from block validator error message
		header = &types.Header{
			Root:       common.HexToHash(merkleRoot),
			Number:     big.NewInt(int64(i)),
			ParentHash: parentBlock.Hash(),
			Coinbase:   common.HexToAddress(blockCoinbase),
		}

		header.Extra = generateV2Extra(int64(i)-900, parentBlock, signer, signFn, nil)

		block, err := createBlockFromHeader(blockchain, header, nil, signer, signFn, config)
		if err != nil {
			t.Fatal(err)
		}
		err = blockchain.InsertBlock(block)
		assert.Nil(t, err)
		parentBlock = block
	}
	t.Logf("build epoch block with new set of masternodes")
	blockCoinbase := fmt.Sprintf("0xaaa0000000000000000000000000000000001800")
	//Get from block validator error message
	header = &types.Header{
		Root:       common.HexToHash(merkleRoot),
		Number:     big.NewInt(int64(1800)),
		ParentHash: parentBlock.Hash(),
		Coinbase:   common.HexToAddress(blockCoinbase),
	}

	header.Extra = generateV2Extra(900, parentBlock, signer, signFn, nil)
	validators := []byte{}

	snap, err := x.GetSnapshot(blockchain, parentBlock.Header())
	assert.Nil(t, err)

	for _, v := range snap.NextEpochCandidates {
		validators = append(validators, v[:]...)
	}
	// set up 1 more masternode to make it difference
	validators = append(validators, voterAddr[:]...)
	header.Validators = validators
	block, err := createBlockFromHeader(blockchain, header, nil, signer, signFn, config)
	if err != nil {
		t.Fatal(err)
	}
	err = blockchain.InsertBlock(block)
	assert.Nil(t, err)
	parentBlock = block

	var extraField types.ExtraFields_v2
	err = utils.DecodeBytesExtraFields(parentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	timeoutForSign := &types.TimeoutForSign{
		Round:     types.Round(899),
		GapNumber: 450,
	}

	// Sign from acc 1, 2, 3 and voter
	acc1SignedHash := SignHashByPK(acc1Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	acc2SignedHash := SignHashByPK(acc2Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	acc3SignedHash := SignHashByPK(acc3Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	voterSignedHash := SignHashByPK(voterKey, types.TimeoutSigHash(timeoutForSign).Bytes())

	var signatures []types.Signature
	signatures = append(signatures, acc1SignedHash, acc2SignedHash, acc3SignedHash, voterSignedHash)

	newTC := &types.TimeoutCert{
		Round:      timeoutForSign.Round,
		Signatures: signatures,
		GapNumber:  timeoutForSign.GapNumber,
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  extraField.QuorumCert,
		HighestTimeoutCert: newTC,
	}

	x.SetPropertiesFaker(syncInfoMsg.HighestQuorumCert, &types.TimeoutCert{
		Round:      types.Round(898),
		Signatures: []types.Signature{},
	})

	verified, err := x.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.True(t, verified)
	assert.Nil(t, err)
}

// A node resends its stored highest TC with every timeout-sync SyncInfo. Once
// the head is more than epoch*3 past the gap block, the receiver must still
// process the QC, which it needs to catch up, but must not relay the TC.
func TestVerifySyncInfoProcessesQCWhenTCGapOutOfWindow(t *testing.T) {
	t.Parallel()
	// Head 3255 puts gap 450 2805 behind, beyond the 2700 window of the 900/450 schedule
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 3255, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, &types.TimeoutCert{})

	// The TC round is the forged field; SyncInfo.Hash() covers it, so these are
	// two distinct messages on the wire.
	variant := func(round types.Round) *types.SyncInfo {
		return &types.SyncInfo{
			HighestQuorumCert:  incoming.QuorumCert,
			HighestTimeoutCert: &types.TimeoutCert{Round: round, Signatures: []types.Signature{{1}}, GapNumber: 450},
		}
	}
	first, second := variant(types.Round(2)), variant(types.Round(3))
	assert.NotEqual(t, first.Hash(), second.Hash(), "the forged variants must be distinct before verification")

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, first)
	assert.Nil(t, err)
	assert.True(t, verified, "an out-of-window TC must not discard the QC in the same syncInfo")

	assert.Equal(t, types.Round(0), first.HighestTimeoutCert.Round, "an out-of-window TC must be removed from the message")
	assert.Empty(t, first.HighestTimeoutCert.Signatures)
	assert.Zero(t, first.HighestTimeoutCert.GapNumber)

	verified, err = engineV2.VerifySyncInfoMessage(blockchain, second)
	assert.Nil(t, err)
	assert.True(t, verified)
	assert.Equal(t, first.Hash(), second.Hash(), "removing the certificate must collapse every forged variant to one relay hash")
}

// A gap above the head has no canonical header, so the gate must reject it
// before getSnapshot, whose miss would otherwise discard the whole message.
func TestVerifySyncInfoProcessesQCWhenTCGapAheadOfHead(t *testing.T) {
	t.Parallel()
	// Head 1400 puts gap 2250 850 above it, inside the 2700 window of the 900/450 schedule
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 1400, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, &types.TimeoutCert{})

	// Two variants differing only in the forged TC round; removing the certificate must collapse them to one relay hash
	variant := func(round types.Round) *types.SyncInfo {
		return &types.SyncInfo{
			HighestQuorumCert:  incoming.QuorumCert,
			HighestTimeoutCert: &types.TimeoutCert{Round: round, Signatures: []types.Signature{{1}}, GapNumber: 2250},
		}
	}
	first, second := variant(types.Round(2)), variant(types.Round(3))

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, first)
	assert.Nil(t, err)
	assert.True(t, verified, "a TC gap above the head must not discard the QC in the same syncInfo")
	assert.Equal(t, types.Round(0), first.HighestTimeoutCert.Round, "the unreachable certificate must be removed from the message")
	assert.Empty(t, first.HighestTimeoutCert.Signatures)
	assert.Zero(t, first.HighestTimeoutCert.GapNumber)

	verified, err = engineV2.VerifySyncInfoMessage(blockchain, second)
	assert.Nil(t, err)
	assert.True(t, verified)
	assert.Equal(t, first.Hash(), second.Hash(), "removing the certificate must collapse every forged variant to one relay hash")
}

// A forged TC round passes the freshness check and gives each variant its own
// SyncInfo hash, so a peer can pair a held QC with a stream of them. After the
// gate drops the certificate, a QC not newer than the highest must not pass.
func TestVerifySyncInfoRejectsForgedTCRoundsCarryingHeldQC(t *testing.T) {
	t.Parallel()
	// Head 3255 puts gap 450 outside the epoch*3 window, so the gate drops each
	// certificate before any snapshot or signature work.
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 3255, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	// This node already holds the QC every variant carries
	engineV2.SetPropertiesFaker(incoming.QuorumCert, &types.TimeoutCert{})

	variant := func(round types.Round) *types.SyncInfo {
		return &types.SyncInfo{
			HighestQuorumCert:  incoming.QuorumCert,
			HighestTimeoutCert: &types.TimeoutCert{Round: round, Signatures: []types.Signature{{1}}, GapNumber: 450},
		}
	}
	first, second := variant(types.Round(1000)), variant(types.Round(1001))
	assert.NotEqual(t, first.Hash(), second.Hash(), "the forged variants must be distinct before verification")

	for _, msg := range []*types.SyncInfo{first, second} {
		verified, err := engineV2.VerifySyncInfoMessage(blockchain, msg)
		assert.Nil(t, err, "a forged TC round must not turn a held QC into an error")
		assert.False(t, verified, "a variant whose QC is already held must not be relayed or processed")
	}
}

// SyncInfoHandler must still process the QC in a SyncInfo whose certificate is
// outside the window, and must not adopt that certificate.
func TestSyncInfoHandlerSkipsOutOfWindowTC(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 3255, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, &types.TimeoutCert{})

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(2), Signatures: []types.Signature{{1}}, GapNumber: 450},
	}

	err := engineV2.SyncInfoHandler(blockchain, syncInfoMsg)
	assert.Nil(t, err)

	_, _, highestQuorumCert, highestTC, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, incoming.QuorumCert, highestQuorumCert, "the QC in the same message must still be processed")
	assert.Equal(t, types.Round(0), highestTC.Round, "an out-of-window TC must not become the highest TC")
}

// The head can move between VerifySyncInfoMessage and the handler, so adoption
// must re-verify; gap 450 has a snapshot at head 1400, so both cases reach the
// signature checks.
func TestSyncInfoHandlerVerifiesTCBeforeAdopting(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 1400, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	handler := func(tc *types.TimeoutCert) error {
		return engineV2.SyncInfoHandler(blockchain, &types.SyncInfo{HighestQuorumCert: incoming.QuorumCert, HighestTimeoutCert: tc})
	}
	signedHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(2), GapNumber: 450}).Bytes()

	// Recoverable, threshold-meeting signatures from keys outside the masternode set
	t.Run("signature mismatch", func(t *testing.T) {
		var signatures []types.Signature
		for _, key := range []*ecdsa.PrivateKey{protector1Key, protector2Key, observer1Key, observer2Key} {
			signatures = append(signatures, SignHashByPK(key, signedHash))
		}
		err := handler(&types.TimeoutCert{Round: types.Round(2), Signatures: signatures, GapNumber: 450})
		if assert.Error(t, err, "a certificate nobody in the masternode set signed must be reported") {
			assert.Contains(t, err.Error(), "signature mis-match")
			assert.ErrorIs(t, err, utils.ErrSignerNotMasternode, "logged at Debug, not Warn")
		}
		_, _, _, highestTC, _, _ := engineV2.GetPropertiesFaker()
		assert.Equal(t, types.Round(0), highestTC.Round, "an unauthenticated TC must not become the highest TC")
	})

	// One valid masternode signature, below the 4-of-5 threshold here
	t.Run("below signature threshold", func(t *testing.T) {
		err := handler(&types.TimeoutCert{Round: types.Round(2), Signatures: []types.Signature{SignHashByPK(acc1Key, signedHash)}, GapNumber: 450})
		assert.ErrorIs(t, err, utils.ErrInvalidTCSignatures)
		_, _, _, highestTC, _, _ := engineV2.GetPropertiesFaker()
		assert.Equal(t, types.Round(0), highestTC.Round)
	})
}

// A restarted node puts the blank certificate into every SyncInfo; skipping
// verification for it keeps a processed QC from turning into an error.
func TestSyncInfoHandlerSkipsBlankTC(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(0), Signatures: []types.Signature{}},
	}

	err := engineV2.SyncInfoHandler(blockchain, syncInfoMsg)
	assert.Nil(t, err, "the blank TC must not turn a processed QC into an error")

	round, _, highestQuorumCert, highestTC, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(5), round)
	assert.Equal(t, incoming.QuorumCert, highestQuorumCert)
	assert.Equal(t, types.Round(0), highestTC.Round)
}

// The certificate is handed over still attached, the state a caller that
// skipped VerifySyncInfoMessage would produce. The handler gates it against
// its own head, where gap 4050 stays above both head 905 and the advanced 1400.
func TestSyncInfoHandlerSkipsTCTheGateRejectsAtItsOwnHead(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, &types.TimeoutCert{})

	aheadTC := func() *types.TimeoutCert {
		return &types.TimeoutCert{Round: types.Round(2), Signatures: []types.Signature{{1}}, GapNumber: 4050}
	}
	syncInfoMsg := &types.SyncInfo{HighestQuorumCert: incoming.QuorumCert, HighestTimeoutCert: aheadTC()}
	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.Nil(t, err)
	assert.True(t, verified, "a TC gap above the head must not discard the QC")
	assert.Equal(t, types.Round(0), syncInfoMsg.HighestTimeoutCert.Round, "the certificate must not stay attached for the caller to relay")

	// Advance the head to 1400, still below gap 4050: the handler's gate must
	// reject the certificate again and leave the highest TC untouched.
	parent := currentBlock
	for i := 906; i <= 1400; i++ {
		block := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, parent, i, int64(i)-params.TestXDPoSMockChainConfig.XDPoS.V2.SwitchBlock.Int64(), signer.Hex(), signer, signFn, nil, nil, "")
		if err := blockchain.InsertBlock(block); err != nil {
			t.Fatal(err)
		}
		parent = block
	}

	unremoved := &types.SyncInfo{HighestQuorumCert: incoming.QuorumCert, HighestTimeoutCert: aheadTC()}
	err = engineV2.SyncInfoHandler(blockchain, unremoved)
	assert.Nil(t, err, "the handler skips the certificate the gate rejects at its own head")

	_, _, _, highestTC, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(0), highestTC.Round, "a TC the handler never verified must not be adopted")
}

// An admitted certificate is authenticated, stays attached, and is adopted:
// dropping rejected ones must not drop accepted ones.
func TestSyncInfoHandlerAdoptsVerifiedTC(t *testing.T) {
	t.Parallel()
	// Gap 450 has a snapshot at head 1400 and is inside the window there
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 1400, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	signedHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(2), GapNumber: 450}).Bytes()
	var signatures []types.Signature
	for _, key := range []*ecdsa.PrivateKey{acc1Key, acc2Key, acc3Key, voterKey} {
		signatures = append(signatures, SignHashByPK(key, signedHash))
	}
	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(2), Signatures: signatures, GapNumber: 450},
	}

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.Nil(t, err)
	assert.True(t, verified)
	assert.Equal(t, types.Round(2), syncInfoMsg.HighestTimeoutCert.Round, "a verified certificate must stay on the message")

	assert.Nil(t, engineV2.SyncInfoHandler(blockchain, syncInfoMsg))
	_, _, _, highestTC, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(2), highestTC.Round, "the handler must adopt the certificate it verified")
}

// Bfter relays a SyncInfo before SyncInfoHandler runs, so an out-of-window
// certificate must already be gone from the payload that reaches the channel.
func TestSyncInfoRelayPayloadDropsOutOfWindowTC(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 3255, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, &types.TimeoutCert{})

	// SetConsensusFuns points the Bfter at the engine's broadcast channel, and
	// SyncInfo enqueues the message there before running the handler.
	b := bft.New(bft.BroadcastFns{}, blockchain, func() uint64 { return 3255 })
	b.InitEpochNumber()
	b.SetConsensusFuns(blockchain.Engine())

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(2), Signatures: []types.Signature{{1}}, GapNumber: 450},
	}
	errCh := make(chan error, 1)
	go func() { errCh <- b.SyncInfo("peer", syncInfoMsg) }()

	// The engine broadcasts timeouts, and on the timeout-sync threshold its own
	// SyncInfo, on the same channel; accept only the message under test.
	wantQC := incoming.QuorumCert.ProposedBlockInfo.Number
	deadline := time.After(5 * time.Second)
	var relayed *types.SyncInfo
	for relayed == nil {
		select {
		case raw := <-engineV2.BroadcastCh:
			if si, ok := raw.(*types.SyncInfo); ok && si.HighestQuorumCert != nil && si.HighestQuorumCert.ProposedBlockInfo.Number.Cmp(wantQC) == 0 {
				relayed = si
			}
		case <-deadline:
			t.Fatal("the SyncInfo under test never reached the broadcast channel")
		}
	}
	assert.NoError(t, <-errCh)
	assert.Equal(t, types.Round(0), relayed.HighestTimeoutCert.Round, "an unauthenticated TC must not be relayed")
	assert.Empty(t, relayed.HighestTimeoutCert.Signatures)
	assert.Zero(t, relayed.HighestTimeoutCert.GapNumber)
}

// The exemption covers only the blank placeholder: a certificate with a
// resolving gap is authenticated in full, and one signed outside the
// masternode set fails instead of being dropped.
func TestVerifySyncInfoRejectsForgedTCCarryingSignatures(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 1400, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, &types.TimeoutCert{})

	// Gap 450 has a snapshot at head 1400, inside the window, so verification reaches the signature check
	signedHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(2), GapNumber: 450}).Bytes()
	var signatures []types.Signature
	for _, key := range []*ecdsa.PrivateKey{protector1Key, protector2Key, observer1Key, observer2Key} {
		signatures = append(signatures, SignHashByPK(key, signedHash))
	}
	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(2), Signatures: signatures, GapNumber: 450},
	}

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	if assert.Error(t, err, "a certificate nobody in the masternode set signed must be reported") {
		assert.Contains(t, err.Error(), "signature mis-match")
		assert.ErrorIs(t, err, utils.ErrSignerNotMasternode, "logged at Debug, not Warn")
	}
	assert.False(t, verified)
	assert.Equal(t, types.Round(2), syncInfoMsg.HighestTimeoutCert.Round, "a forged certificate must not be dropped as a local condition")
}

// The handler must still process the QC in a SyncInfo whose certificate names a gap
// block this node cannot resolve, and must not adopt that certificate.
func TestSyncInfoHandlerSkipsTCWhenGapSnapshotUnavailable(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, &types.TimeoutCert{})

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(2), Signatures: []types.Signature{{1}}, GapNumber: 0},
	}

	err := engineV2.SyncInfoHandler(blockchain, syncInfoMsg)
	assert.Nil(t, err, "a gap block this node cannot resolve must not turn a processed QC into an error")

	_, _, highestQuorumCert, highestTC, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, incoming.QuorumCert, highestQuorumCert, "the QC in the same message must still be processed")
	assert.Equal(t, types.Round(0), highestTC.Round, "a certificate the handler could not check must not be adopted")
}
