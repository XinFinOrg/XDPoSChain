// Copyright 2016 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package params

import (
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/XinFinOrg/XDPoSChain/common"
)

// ChainConfig is the core config which determines the blockchain settings.
//
// ChainConfig is stored in the database on a per block basis. This means
// that any network, identified by its genesis block, can have its own
// set of configuration options.
//
// Clone/Equal selection guide:
//
//  1. Need: deep copy for normal runtime use
//     API: Clone
//     Notes: preserves runtime metadata (json field presence and built-in
//     override markers)
//
//  2. Need: prepare a config for backfill compatibility logic
//     API: CloneForBackfill
//     Notes: keeps tracked JSON presence when captured from JSON; otherwise
//     infers field presence from populated values
//
//  3. Need: serialize a config without runtime-only JSON presence metadata.
//     API: CloneForJSON
//     Notes: clears JSON presence tracking and built-in override markers before
//     marshaling
//
//  4. Need: compare semantic config values (ignore runtime-only metadata)
//     API: Equal
//     Notes: preferred for behavior and compatibility checks.
//
//  5. Need: compare exact JSON output stability
//     API: MarshalJSON
//     Notes: use byte comparison only for persistence and audit serialization
//     checks
type ChainConfig struct {
	ChainID *big.Int `json:"chainId"` // Chain id identifies the current chain and is used for replay protection

	HomesteadBlock *big.Int `json:"homesteadBlock,omitempty"` // Homestead switch block (nil = no fork, 0 = already homestead)

	DAOForkBlock   *big.Int `json:"daoForkBlock,omitempty"`   // TheDAO hard-fork switch block (nil = no fork)
	DAOForkSupport bool     `json:"daoForkSupport,omitempty"` // Whether the nodes supports or opposes the DAO hard-fork

	// EIP150 implements the Gas price changes (https://github.com/ethereum/EIPs/issues/150)
	EIP150Block *big.Int `json:"eip150Block,omitempty"` // EIP150 HF block (nil = no fork)
	EIP155Block *big.Int `json:"eip155Block,omitempty"` // EIP155 HF block
	EIP158Block *big.Int `json:"eip158Block,omitempty"` // EIP158 HF block

	ByzantiumBlock      *big.Int `json:"byzantiumBlock,omitempty"`      // Byzantium switch block (nil = no fork, 0 = already on byzantium)
	ConstantinopleBlock *big.Int `json:"constantinopleBlock,omitempty"` // Constantinople switch block (nil = no fork, 0 = already activated)

	PetersburgBlock *big.Int `json:"petersburgBlock,omitempty"`
	IstanbulBlock   *big.Int `json:"istanbulBlock,omitempty"`
	BerlinBlock     *big.Int `json:"berlinBlock,omitempty"`
	LondonBlock     *big.Int `json:"londonBlock,omitempty"`
	MergeBlock      *big.Int `json:"mergeBlock,omitempty"`
	ShanghaiBlock   *big.Int `json:"shanghaiBlock,omitempty"`
	EIP1559Block    *big.Int `json:"eip1559Block,omitempty"`
	CancunBlock     *big.Int `json:"cancunBlock,omitempty"`
	PragueBlock     *big.Int `json:"pragueBlock,omitempty"`
	OsakaBlock      *big.Int `json:"osakaBlock,omitempty"`
	AmsterdamBlock  *big.Int `json:"amsterdamBlock,omitempty"`

	TIP2019Block                *big.Int `json:"tip2019Block,omitempty"`
	TIPSigningBlock             *big.Int `json:"tipSigningBlock,omitempty"`
	TIPRandomizeBlock           *big.Int `json:"tipRandomizeBlock,omitempty"`
	TIPIncreaseMasternodesBlock *big.Int `json:"tipIncreaseMasternodesBlock,omitempty"`
	DenylistBlock               *big.Int `json:"denylistBlock,omitempty"`
	TIPNoHalvingMNRewardBlock   *big.Int `json:"tipNoHalvingMNRewardBlock,omitempty"`
	TIPXDCXBlock                *big.Int `json:"tipXDCXBlock,omitempty"`
	TIPXDCXLendingBlock         *big.Int `json:"tipXDCXLendingBlock,omitempty"`
	TIPXDCXCancellationFeeBlock *big.Int `json:"tipXDCXCancellationFeeBlock,omitempty"`
	TIPTRC21FeeBlock            *big.Int `json:"tipTRC21FeeBlock,omitempty"`
	TIPBaseFeeBurnBlock         *big.Int `json:"tipBaseFeeBurnBlock,omitempty"`
	Gas50xBlock                 *big.Int `json:"gas50xBlock,omitempty"`
	Gas2500xBlock               *big.Int `json:"gas2500xBlock,omitempty"`
	TIPXDCXMinerDisableBlock    *big.Int `json:"tipXDCXMinerDisableBlock,omitempty"`
	TIPXDCXReceiverDisableBlock *big.Int `json:"tipXDCXReceiverDisableBlock,omitempty"`
	DynamicGasLimitBlock        *big.Int `json:"dynamicGasLimitBlock,omitempty"`
	// TIPFixedRewardBlock (formerly TIPUpgradeRewardBlock) switches on the
	// tiered masternode/protector/observer reward with a fixed per-node payout.
	// Its payout logic is wrong: any node that signs at least one sign slot in
	// the rewarded epoch gets the full reward, however few slots it signed.
	// It is already live on testnet, so it must stay as is to replay that
	// history; new networks should use TIPProportionalRewardBlock instead.
	TIPFixedRewardBlock        *big.Int `json:"tipFixedRewardBlock,omitempty"`
	TIPUpgradePenaltyBlock     *big.Int `json:"tipUpgradePenaltyBlock,omitempty"`
	TIPEpochHalvingBlock       *big.Int `json:"tipEpochHalvingBlock,omitempty"`
	TIPProportionalRewardBlock *big.Int `json:"tipProportionalRewardBlock,omitempty"`
	// TIPFoundationWalletBlock moves the foundation share of the epoch reward
	// from XDPoS.FoundationWalletAddr to XDPoS.NewFoundationWalletAddr. Rewards
	// paid at checkpoints before this block keep going to the old address, so
	// the chain history replays unchanged.
	TIPFoundationWalletBlock *big.Int `json:"tipFoundationWalletBlock,omitempty"`
	// TIPValidatorOrderBlock makes an epoch-switch header's validator list match
	// the expected list in order, not only as a set. The order is the next
	// epoch's leader schedule. Headers below this block keep the set check, so
	// the chain history replays unchanged.
	TIPValidatorOrderBlock *big.Int `json:"tipValidatorOrderBlock,omitempty"`
	// TIPRandomizeDisableBlock ends the special treatment of the randomize
	// contract (0x90). Its secrets and openings are only read by XDPoS v1, so
	// from this block nodes stop creating randomize txs, and a tx to 0x90 is a
	// regular contract call that pays gas like any other.
	TIPRandomizeDisableBlock *big.Int `json:"tipRandomizeDisableBlock,omitempty"`
	// TIPSignTxRulesBlock makes the sign transaction rules part of block
	// validation: from this block on, a transaction to BlockSigners must be a
	// legacy sign call from a current candidate for a recent merge block, with at
	// most one per sender per block. See core.SignTxRules.
	TIPSignTxRulesBlock *big.Int `json:"tipSignTxRulesBlock,omitempty"`

	TRC21IssuerSMC         common.Address `json:"trc21IssuerSMC,omitempty"`
	XDCXListingSMC         common.Address `json:"xdcxListingSMC,omitempty"`
	RelayerRegistrationSMC common.Address `json:"relayerRegistrationSMC,omitempty"`
	LendingRegistrationSMC common.Address `json:"lendingRegistrationSMC,omitempty"`

	// Various consensus engines
	Ethash *EthashConfig `json:"ethash,omitempty"`
	Clique *CliqueConfig `json:"clique,omitempty"`
	XDPoS  *XDPoSConfig  `json:"XDPoS,omitempty"`

	runtime chainConfigRuntimeMetadata `json:"-"`
}

type chainConfigRuntimeMetadata struct {
	customBuiltInGenesisOverride bool
	json                         jsonFieldPresence
}

func (m chainConfigRuntimeMetadata) clone() chainConfigRuntimeMetadata {
	m.json = m.json.clone()
	return m
}

func (m *chainConfigRuntimeMetadata) setBuiltInGenesisOverride(enabled bool) {
	if m != nil {
		m.customBuiltInGenesisOverride = enabled
	}
}

func (m *chainConfigRuntimeMetadata) hasBuiltInGenesisOverride() bool {
	return m != nil && m.customBuiltInGenesisOverride
}

type jsonFieldPresence struct {
	keys     map[string]struct{}
	tracked  bool
	preserve bool
}

func (p jsonFieldPresence) clone() jsonFieldPresence {
	if p.keys == nil {
		return p
	}
	keys := p.keys
	p.keys = make(map[string]struct{}, len(keys))
	for key := range keys {
		p.keys[key] = struct{}{}
	}
	return p
}

func (p *jsonFieldPresence) capture(raw map[string]json.RawMessage) {
	if p == nil {
		return
	}
	p.tracked = true
	p.preserve = true
	p.keys = make(map[string]struct{}, len(raw))
	for key := range raw {
		p.keys[key] = struct{}{}
	}
}

func (p *jsonFieldPresence) startInferredTracking() {
	if p == nil {
		return
	}
	p.tracked = true
	p.preserve = false
	p.keys = make(map[string]struct{})
}

func (p *jsonFieldPresence) clear() {
	if p == nil {
		return
	}
	p.keys = nil
	p.tracked = false
	p.preserve = false
}

func (p *jsonFieldPresence) hasTracking() bool {
	return p != nil && p.tracked
}

func (p *jsonFieldPresence) mark(key string) {
	if p == nil {
		return
	}
	if p.keys == nil {
		p.keys = make(map[string]struct{})
	}
	p.keys[key] = struct{}{}
}

func (p *jsonFieldPresence) isMissing(key string, fallback bool) bool {
	if p == nil || !p.tracked {
		return fallback
	}
	return !p.has(key)
}

// has reports whether key was present in the decoded JSON; encoding/json matches
// object keys to field names case-insensitively, so another spelling still counts.
func (p *jsonFieldPresence) has(key string) bool {
	if p == nil || !p.tracked {
		return false
	}
	if _, ok := p.keys[key]; ok {
		return true
	}
	for stored := range p.keys {
		if strings.EqualFold(stored, key) {
			return true
		}
	}
	return false
}

// EthashConfig is the consensus engine configs for proof-of-work based sealing.
type EthashConfig struct{}

// String implements the stringer interface, returning the consensus engine details.
func (c *EthashConfig) String() string {
	return "ethash"
}

// CliqueConfig is the consensus engine configs for proof-of-authority based sealing.
type CliqueConfig struct {
	Period uint64 `json:"period"` // Number of seconds between blocks to enforce
	Epoch  uint64 `json:"epoch"`  // Epoch length to reset votes and checkpoint
}

// String implements the stringer interface, returning the consensus engine details.
func (c *CliqueConfig) String() string {
	return "clique"
}

// UnmarshalJSON captures field presence so strict missing-field backfill can
// distinguish omitted keys from explicit zero-values. Unmarshal replaces the
// entire config, so runtime-only markers such as the built-in genesis override
// annotation are intentionally cleared and must be recomputed by the caller.
func (c *ChainConfig) UnmarshalJSON(data []byte) error {
	type chainConfigAlias ChainConfig
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var decoded chainConfigAlias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	next := ChainConfig(decoded)
	if err := next.decodeLegacyTIPFixedRewardBlock(raw); err != nil {
		return err
	}
	next.runtime = chainConfigRuntimeMetadata{}
	*c = next
	c.runtime.json.capture(raw)
	return nil
}

// legacyTIPFixedRewardJSONKey is the key TIPFixedRewardBlock was stored under
// before it was renamed from TIPUpgradeRewardBlock. Genesis files and chain
// configs already persisted by older nodes still carry it.
const legacyTIPFixedRewardJSONKey = "tipUpgradeRewardBlock"

// decodeLegacyTIPFixedRewardBlock maps the legacy tipUpgradeRewardBlock key onto
// TIPFixedRewardBlock and rewrites raw to the current key, so field presence is
// tracked under the name the config is marshaled with. Both keys carrying
// different values is rejected rather than silently picking one.
//
// The mapping is one-way: once a node writes its config back, it is stored
// under tipFixedRewardBlock, which older binaries do not know. They read the
// fork as unset, so a node must not be downgraded on the same database after
// running this binary.
func (c *ChainConfig) decodeLegacyTIPFixedRewardBlock(raw map[string]json.RawMessage) error {
	legacy, ok := raw[legacyTIPFixedRewardJSONKey]
	if !ok {
		return nil
	}
	delete(raw, legacyTIPFixedRewardJSONKey)
	var legacyBlock *big.Int
	if err := json.Unmarshal(legacy, &legacyBlock); err != nil {
		return fmt.Errorf("invalid chain config field %s: %w", legacyTIPFixedRewardJSONKey, err)
	}
	if _, ok := raw["tipFixedRewardBlock"]; ok {
		if !configNumEqual(c.TIPFixedRewardBlock, legacyBlock) {
			return fmt.Errorf("invalid chain config: tipFixedRewardBlock %v conflicts with legacy %s %v", c.TIPFixedRewardBlock, legacyTIPFixedRewardJSONKey, legacyBlock)
		}
		return nil
	}
	c.TIPFixedRewardBlock = legacyBlock
	raw["tipFixedRewardBlock"] = legacy
	return nil
}

// MarshalJSON preserves explicitly provided zero-values so persistence can
// round-trip the difference between omitted keys and deliberate null/false/
// zero-address overrides.
func (c *ChainConfig) MarshalJSON() ([]byte, error) {
	if c == nil {
		return []byte("null"), nil
	}
	type chainConfigAlias ChainConfig
	data, err := json.Marshal(chainConfigAlias(*c))
	if err != nil || !c.runtime.json.tracked || !c.runtime.json.preserve || len(c.runtime.json.keys) == 0 {
		return data, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		raw = make(map[string]json.RawMessage)
	}
	fieldValues := make(map[string]any, len(chainConfigTopLevelFields))
	for _, field := range chainConfigTopLevelFields {
		fieldValues[field.jsonKey] = field.marshalValue(c)
	}
	for key := range c.runtime.json.keys {
		canonical := key
		value, ok := fieldValues[key]
		if !ok {
			// Emit a declaration tracked under another spelling under the canonical
			// key, otherwise an explicit null would be dropped on the next write.
			for _, field := range chainConfigTopLevelFields {
				if strings.EqualFold(field.jsonKey, key) {
					canonical, value, ok = field.jsonKey, field.marshalValue(c), true
					break
				}
			}
		}
		if !ok {
			continue
		}
		if _, ok := raw[canonical]; ok {
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal chain config field %s: %w", canonical, err)
		}
		raw[canonical] = encoded
	}
	return json.Marshal(raw)
}

// Clone supports both the current and legacy typo-ed JSON key for
func (c *ChainConfig) Clone() *ChainConfig {
	if c == nil {
		return nil
	}
	clone := *c
	for _, field := range chainConfigTopLevelFields {
		field.clone(&clone, c)
	}
	clone.runtime = c.runtime.clone()
	return &clone
}

// CloneForBackfill returns a clone whose JSON field presence metadata is ready
// for compatibility backfill. Existing tracked presence is preserved; otherwise
// the clone infers explicit top-level fields from the populated config.
func (c *ChainConfig) CloneForBackfill() *ChainConfig {
	if c == nil {
		return nil
	}
	clone := c.Clone()
	if clone.runtime.json.hasTracking() && clone.runtime.json.preserve {
		return clone
	}
	clone.runtime.json.startInferredTracking()
	for _, field := range chainConfigTopLevelFields {
		if field.shouldInferPresence(clone) {
			clone.runtime.json.mark(field.jsonKey)
		}
	}
	clone.XDPoS = clone.XDPoS.cloneWithInferredFieldPresence()
	return clone
}

// CloneForJSON returns a clone with runtime-only metadata removed so JSON
// marshaling exposes only user-visible configuration fields.
func (c *ChainConfig) CloneForJSON() *ChainConfig {
	clone := c.Clone()
	if clone == nil {
		return nil
	}
	clone.runtime.json.clear()
	clone.runtime.setBuiltInGenesisOverride(false)
	return clone
}

// Equal reports whether two chain configs are semantically equal after
// excluding runtime-only metadata.
func (c *ChainConfig) Equal(other *ChainConfig) bool {
	if c == other {
		return true
	}
	if c == nil || other == nil {
		return c == nil && other == nil
	}
	if !sameChainID(c.ChainID, other.ChainID) || c.DAOForkSupport != other.DAOForkSupport {
		return false
	}
	equal := true
	ForEachChainConfigForkBlockPair(c, other, func(_ string, aValue, bValue *big.Int) {
		if equal && !sameChainID(aValue, bValue) {
			equal = false
		}
	})
	if !equal {
		return false
	}
	ForEachChainConfigXDCSystemContractPair(c, other, func(_ string, aValue, bValue common.Address) {
		if equal && aValue != bValue {
			equal = false
		}
	})
	if !equal {
		return false
	}
	if (c.Ethash == nil) != (other.Ethash == nil) {
		return false
	}
	if !chainConfigSemanticCliqueEqual(c.Clique, other.Clique) {
		return false
	}
	return chainConfigSemanticXDPoSEqual(c.XDPoS, other.XDPoS)
}

func chainConfigSemanticCliqueEqual(a, b *CliqueConfig) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Period == b.Period && a.Epoch == b.Epoch
}

func chainConfigSemanticXDPoSEqual(a, b *XDPoSConfig) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Period == b.Period &&
		a.Epoch == b.Epoch &&
		a.Reward == b.Reward &&
		a.RewardCheckpoint == b.RewardCheckpoint &&
		a.Gap == b.Gap &&
		a.FoundationWalletAddr == b.FoundationWalletAddr &&
		a.NewFoundationWalletAddr == b.NewFoundationWalletAddr &&
		a.MaxMasternodesV2 == b.MaxMasternodesV2 &&
		a.SkipV1Validation == b.SkipV1Validation &&
		chainConfigSemanticV2Equal(a.V2, b.V2)
}

func chainConfigSemanticV2Equal(a, b *V2) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	equal := true
	a.WithReadOnlyView(func(leftSwitchEpoch uint64, leftSwitchBlock *big.Int, leftCurrentConfig *V2Config, leftAllConfigs map[uint64]*V2Config, _ []uint64) {
		if !equal {
			return
		}
		b.WithReadOnlyView(func(rightSwitchEpoch uint64, rightSwitchBlock *big.Int, rightCurrentConfig *V2Config, rightAllConfigs map[uint64]*V2Config, _ []uint64) {
			if leftSwitchEpoch != rightSwitchEpoch || !sameChainID(leftSwitchBlock, rightSwitchBlock) {
				equal = false
				return
			}
			if !sameV2RuntimeConfig(leftCurrentConfig, rightCurrentConfig) {
				equal = false
				return
			}
			if (leftAllConfigs == nil) != (rightAllConfigs == nil) {
				equal = false
				return
			}
			if len(leftAllConfigs) != len(rightAllConfigs) {
				equal = false
				return
			}
			for round, cfg := range leftAllConfigs {
				other, ok := rightAllConfigs[round]
				if !ok || !sameV2RuntimeConfig(cfg, other) {
					equal = false
					return
				}
			}
		})
	})
	return equal
}

// SetBuiltInGenesisOverride marks whether this config is a same-hash custom
// override of a bundled built-in genesis.
func (c *ChainConfig) SetBuiltInGenesisOverride(enabled bool) {
	if c != nil {
		c.runtime.setBuiltInGenesisOverride(enabled)
	}
}

func (c *ChainConfig) hasBuiltInGenesisOverride() bool {
	return c != nil && c.runtime.hasBuiltInGenesisOverride()
}

// isBuiltInTestNetwork reports whether chainID permits reduced startup checks.
func isBuiltInTestNetwork(chainID *big.Int) bool {
	if chainID == nil || !chainID.IsUint64() {
		return false
	}
	switch chainID.Uint64() {
	case ConsensusOptionalTestChainID: // AllEthashProtocolChanges, AllDevChainProtocolChanges, AllCliqueProtocolChanges, TestXDPoSMockChainConfig
		return true
	default:
		return false
	}
}

func sameChainID(a, b *big.Int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Cmp(b) == 0
}

func isKnownXDCBuiltInChainID(chainID *big.Int) bool {
	if chainID == nil {
		return false
	}
	return sameChainID(chainID, XDCMainnetChainConfig.ChainID) ||
		sameChainID(chainID, TestnetChainConfig.ChainID) ||
		sameChainID(chainID, DevnetChainConfig.ChainID) ||
		sameChainID(chainID, LocalnetChainConfig.ChainID)
}

func shouldWarnOnCustomLocalnetFallback(dest, src *ChainConfig) bool {
	if dest == nil || src == nil || dest.ChainID == nil {
		return false
	}
	if !sameChainID(src.ChainID, LocalnetChainConfig.ChainID) {
		return false
	}
	if isKnownXDCBuiltInChainID(dest.ChainID) || isBuiltInTestNetwork(dest.ChainID) {
		return false
	}
	return true
}

// requiresXDCForkConfig reports whether the config enables any XDC-specific
// fork schedule or system-contract setting that cannot be inferred from plain
// Ethereum defaults.
func (c *ChainConfig) requiresXDCForkConfig() bool {
	if c == nil {
		return false
	}
	for _, field := range chainConfigXDCForkBlockFields {
		if field.get(c) != nil {
			return true
		}
	}
	for _, field := range chainConfigXDCSystemContractFields {
		if !field.get(c).IsZero() {
			return true
		}
	}
	return c.XDPoS != nil
}

// forkSequenceError reports a standard fork that later slots build on but that
// no schedule declared. The sequence scan and the Petersburg pair check both
// reject through this wording, so it stays written once.
func forkSequenceError(missing, scheduled string, value *big.Int) error {
	return fmt.Errorf("invalid chain config: %w: %s is unset, but %s %v is scheduled", ErrWrongForkSwitchOrder, missing, scheduled, value)
}

// forkOrderError reports a fork that activates before its predecessor. The
// ordered scan and the special-case rules both reject through this wording, so
// it stays written once.
func forkOrderError(before string, beforeValue *big.Int, after string, afterValue *big.Int, hint string) error {
	return fmt.Errorf("invalid chain config: %w: %s %v > %s %v: declare %s at or after %s%s", ErrWrongForkSwitchOrder, before, beforeValue, after, afterValue, after, before, hint)
}

// chainConfigMandatoryXDCForkFields lists the fork fields an XDC-shaped config
// must declare. CheckConfigForkOrder validates them up front, and the fork-order
// diagnostics must not suggest dropping any of them.
var chainConfigMandatoryXDCForkFields = []string{"TIPTRC21FeeBlock", "Gas50xBlock"}

// chainConfigForkOrderSlotCanBeDropped reports whether clearing the named slot
// is a complete repair: it clears the slot and validates the result again. A
// diagnostic only recommends the removal when that config passes, so the
// suggestion cannot be a change the next validation rejects. An operator
// performs the removal as an explicit null in the chain config: an omitted key
// stays open to startup hydration, which refills the slots the backfill source
// declares, and only an explicit null is authoritative on either path. The
// re-validation runs without hints, which is also what keeps the hint
// computation from recursing. It also skips the XDPoS schedule judgement: the
// schedule is independent of the fork slots, so an invalid one must not hide
// the removal a fork-order error names.
func chainConfigForkOrderSlotCanBeDropped(cfg *ChainConfig, name string) bool {
	if cfg == nil {
		return false
	}
	field, ok := chainConfigForkBlockFieldByName(name)
	if !ok {
		return false
	}
	cleared := cfg.Clone()
	field.set(cleared, nil)
	return cleared.checkConfigForkOrder(false, true) == nil
}

// CheckConfigForkOrder validates that configured forks, required addresses, and
// XDPoS settings are internally consistent and activate in a supported order.
func (c *ChainConfig) CheckConfigForkOrder() error {
	return c.checkConfigForkOrder(true, false)
}

// checkConfigForkOrder implements CheckConfigForkOrder. Fork-order errors carry
// a repair hint only when withHints is set; the droppable-slot check evaluates
// candidate repairs by calling this with hints off. skipXDPoSSchedule drops the
// schedule judgement for that probe: the schedule is independent of the fork
// slots, so an invalid one must not hide the removal a fork-order error names.
func (c *ChainConfig) checkConfigForkOrder(withHints, skipXDPoSSchedule bool) error {
	type fork struct {
		name     string
		block    *big.Int
		optional bool
	}
	type requiredAddress struct {
		name  string
		value common.Address
	}
	if c.ChainID == nil {
		return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "ChainID")
	}
	if c.requiresXDCForkConfig() {
		for _, name := range chainConfigMandatoryXDCForkFields {
			field, ok := chainConfigForkBlockFieldByName(name)
			if !ok {
				panic("chain config mandatory fork field is not a known fork field: " + name)
			}
			if field.get(c) == nil {
				return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, name)
			}
		}
		requiredAddresses := make([]requiredAddress, 0, len(chainConfigXDCSystemContractFields))
		for _, field := range chainConfigXDCSystemContractFields {
			requiredAddresses = append(requiredAddresses, requiredAddress{name: field.name, value: field.get(c)})
		}
		for _, addr := range requiredAddresses {
			if addr.value.IsZero() {
				return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, addr.name)
			}
		}
	}
	if c.TIPBaseFeeBurnBlock != nil && c.EIP1559Block == nil {
		return forkSequenceError("EIP1559Block", "TIPBaseFeeBurnBlock", c.TIPBaseFeeBurnBlock)
	}
	// A slot is only offered as droppable when its removal leaves a config that
	// validates. The mandatory XDC fork fields are never offered: the shape
	// requires them even though the sequence scan can pass without them.
	unsetHint := func(string) string { return "" }
	if withHints {
		unsetHint = func(name string) string {
			if c.requiresXDCForkConfig() && slices.Contains(chainConfigMandatoryXDCForkFields, name) {
				return ""
			}
			field, ok := chainConfigForkBlockFieldByName(name)
			if !ok {
				return ""
			}
			if chainConfigForkOrderSlotCanBeDropped(c, name) {
				// The operator edits the chain config file, where the Go field
				// name does not appear: name the JSON key instead.
				return fmt.Sprintf(", or set %q to null in the chain config", field.jsonKey)
			}
			return ""
		}
	}
	var lastFork fork
	var forkOrderErr error
	ForEachChainConfigForkOrderBlock(c, func(name string, block *big.Int, optional bool) {
		if forkOrderErr != nil {
			return
		}
		cur := fork{name: name, block: block, optional: optional}
		if lastFork.name != "" && lastFork.block != nil && cur.block != nil && lastFork.block.Cmp(cur.block) > 0 {
			forkOrderErr = forkOrderError(lastFork.name, lastFork.block, cur.name, cur.block, unsetHint(cur.name))
			return
		}
		if !cur.optional || cur.block != nil {
			lastFork = cur
		}
	})
	if forkOrderErr != nil {
		return forkOrderErr
	}
	// A fork that later standard forks build on must be declared before any
	// later standard fork is scheduled. The linear scan above only compares two
	// forks when both are configured, so a skipped fork slips through it: every
	// slot in this chain config is optional by design.
	var skippedForkErr error
	declared := true
	lastRequired := ""
	ForEachChainConfigForkSequenceBlock(c, func(name string, value *big.Int, required bool) {
		if skippedForkErr != nil {
			return
		}
		// scheduled names the field the value comes from, which is not always the
		// slot itself: Istanbul and Petersburg can be activated through their
		// fallback.
		scheduled := name
		if required {
			value, scheduled = chainConfigForkSequenceEffectiveValue(c, name, value)
		}
		if value != nil && !declared {
			skippedForkErr = forkSequenceError(lastRequired, scheduled, value)
			return
		}
		if required {
			declared = value != nil
			lastRequired = name
		}
	})
	if skippedForkErr != nil {
		return skippedForkErr
	}
	// That scan reports a gap only when a later slot carries a value. Petersburg
	// is paired with Constantinople instead of with a later fork, so a schedule
	// that stops at Constantinople needs a check of its own.
	if missing, trigger, triggerValue, unmet := chainConfigForkSequencePetersburgPair(c); unmet {
		return forkSequenceError(missing, trigger, triggerValue)
	}
	for _, rule := range chainConfigForkOrderSpecialCaseRules {
		before := rule.before.get(c)
		after := rule.after.get(c)
		if !rule.shouldValidate(before, after) {
			continue
		}
		if before.Cmp(after) > 0 {
			return forkOrderError(rule.before.name, before, rule.after.name, after, unsetHint(rule.after.name))
		}
	}
	// The BASEFEE opcode is live from London, but XDC only fills the header base
	// fee from EIP-1559 on; in between the opcode falls back to BaseFeeForOpcode,
	// which is pinned to the Gas50x tier price. A tier above Gas50x taking effect
	// inside that window would make the opcode under-report the schedule.
	if c.Gas2500xBlock != nil && c.LondonBlock != nil {
		windowStart := c.LondonBlock
		if c.Gas2500xBlock.Cmp(windowStart) > 0 {
			windowStart = c.Gas2500xBlock
		}
		if c.EIP1559Block == nil || c.EIP1559Block.Cmp(windowStart) > 0 {
			return fmt.Errorf("invalid chain config: %w: Gas2500xBlock %v takes effect before EIP1559Block %v fills the header base fee", ErrWrongForkSwitchOrder, c.Gas2500xBlock, c.EIP1559Block)
		}
	}
	if c.XDPoS == nil && c.Ethash == nil && c.Clique == nil && !isBuiltInTestNetwork(c.ChainID) {
		return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS")
	}
	if c.XDPoS != nil {
		if c.XDPoS.FoundationWalletAddr.IsZero() {
			return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS.FoundationWalletAddr")
		}
		if c.TIPFoundationWalletBlock != nil {
			if c.XDPoS.NewFoundationWalletAddr.IsZero() {
				return fmt.Errorf("invalid chain config: %w: %s is required when TIPFoundationWalletBlock %v is scheduled", ErrMissingForkSwitch, "XDPoS.NewFoundationWalletAddr", c.TIPFoundationWalletBlock)
			}
			if c.XDPoS.NewFoundationWalletAddr == c.XDPoS.FoundationWalletAddr {
				return fmt.Errorf("invalid chain config: XDPoS.NewFoundationWalletAddr %s equals XDPoS.FoundationWalletAddr", c.XDPoS.NewFoundationWalletAddr.Hex())
			}
		}
		if c.XDPoS.MaxMasternodesV2 == 0 {
			return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS.MaxMasternodesV2")
		}
		if c.XDPoS.V2 == nil {
			return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS.V2")
		}
		if c.XDPoS.V2.SwitchBlock == nil {
			return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS.V2.SwitchBlock")
		}
		if c.XDPoS.V2.CurrentConfig == nil {
			return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS.V2.CurrentConfig")
		}
		if len(c.XDPoS.V2.AllConfigs) == 0 {
			return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS.V2.AllConfigs")
		}
		defaultCfg, ok := c.XDPoS.V2.AllConfigs[0]
		if !ok || defaultCfg == nil {
			return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS.V2.AllConfigs[0]")
		}
		for round, cfg := range c.XDPoS.V2.AllConfigs {
			if cfg == nil {
				return fmt.Errorf("invalid chain config: %w: XDPoS.V2.AllConfigs[%d]", ErrMissingForkSwitch, round)
			}
			if cfg.SwitchRound != round {
				return fmt.Errorf("invalid chain config: %w: XDPoS.V2.AllConfigs[%d].SwitchRound %d", ErrWrongForkSwitchOrder, round, cfg.SwitchRound)
			}
		}
		if err := validateV2ExpTimeoutConfig(c.XDPoS.V2.CurrentConfig, "XDPoS.V2.CurrentConfig.ExpTimeoutConfig"); err != nil {
			return fmt.Errorf("invalid chain config: %w: %v", ErrWrongForkSwitchOrder, err)
		}
		for round, cfg := range c.XDPoS.V2.AllConfigs {
			if err := validateV2ExpTimeoutConfig(cfg, fmt.Sprintf("XDPoS.V2.AllConfigs[%d].ExpTimeoutConfig", round)); err != nil {
				return fmt.Errorf("invalid chain config: %w: %v", ErrWrongForkSwitchOrder, err)
			}
		}
		currentCfg, ok := c.XDPoS.V2.AllConfigs[c.XDPoS.V2.CurrentConfig.SwitchRound]
		if !ok || currentCfg == nil {
			return fmt.Errorf("invalid chain config: %w: %s", ErrMissingForkSwitch, "XDPoS.V2.CurrentConfig")
		}
		if !sameV2RuntimeConfig(currentCfg, c.XDPoS.V2.CurrentConfig) {
			return fmt.Errorf("invalid chain config: %w: %s", ErrWrongForkSwitchOrder, "XDPoS.V2.CurrentConfig")
		}
		// The schedule is judged first: the bound proves Epoch >= 2, so the
		// alignment check below divides by an epoch that cannot be zero. The
		// droppable-slot probe skips both: a schedule is independent of the fork
		// slots, so it must not erase the repair a fork-order error names.
		if !skipXDPoSSchedule {
			if err := c.XDPoS.CheckSchedule(); err != nil {
				return fmt.Errorf("invalid chain config: %w", err)
			}
			if err := CheckSwitchBlockAlignment(c.XDPoS.V2.SwitchBlock, c.XDPoS.Epoch); err != nil {
				return fmt.Errorf("invalid chain config: %w", err)
			}
		}
		if c.TIPRandomizeDisableBlock != nil && c.XDPoS.V2.SwitchBlock.Sign() >= 0 {
			// XDPoS v1 checkpoints (up through V2.SwitchBlock when SwitchBlock > 0)
			// still derive validator ordering from the randomize contract, and
			// CreateTransactionSign stops emitting secrets/openings for any
			// checkpoint at or after TIPRandomizeDisableBlock. Require the fork
			// strictly after V2.SwitchBlock whenever a v1 era exists, while
			// allowing block 0 on v2-from-genesis chains (SwitchBlock == 0).
			if c.XDPoS.V2.SwitchBlock.Sign() > 0 {
				if c.TIPRandomizeDisableBlock.Cmp(c.XDPoS.V2.SwitchBlock) <= 0 {
					return fmt.Errorf("invalid chain config: %w: XDPoS.V2.SwitchBlock %v >= TIPRandomizeDisableBlock %v: declare TIPRandomizeDisableBlock after XDPoS.V2.SwitchBlock%s",
						ErrWrongForkSwitchOrder, c.XDPoS.V2.SwitchBlock, c.TIPRandomizeDisableBlock, unsetHint("TIPRandomizeDisableBlock"))
				}
			} else if c.TIPRandomizeDisableBlock.Sign() < 0 {
				return fmt.Errorf("invalid chain config: %w: TIPRandomizeDisableBlock %v < 0: declare TIPRandomizeDisableBlock at or after 0%s",
					ErrWrongForkSwitchOrder, c.TIPRandomizeDisableBlock, unsetHint("TIPRandomizeDisableBlock"))
			}
		}
	}
	return nil
}

// CheckBaseFeeBurnConfigDeclaration requires the XDC fork shape to be declared
// explicitly when TIPBaseFeeBurnBlock is scheduled, instead of relying on the
// legacy custom-network backfill. JSON configs are judged by tracked key presence,
// CloneForBackfill infers it for programmatic ones; untracked configs fall to
// CheckConfigForkOrder, which judges resolved values.
func (c *ChainConfig) CheckBaseFeeBurnConfigDeclaration() error {
	if c == nil || c.TIPBaseFeeBurnBlock == nil || !c.runtime.json.hasTracking() {
		return nil
	}
	// A Localnet chain ID takes the built-in defaults, which already carry the
	// full XDC fork shape; the declaration check only guards the legacy backfill.
	if c.ChainID != nil && c.ChainID.Cmp(LocalnetChainConfig.ChainID) == 0 {
		return nil
	}
	for _, name := range chainConfigMandatoryXDCForkFields {
		field, ok := chainConfigForkBlockFieldByName(name)
		if !ok {
			panic("chain config mandatory fork field is not a known fork field: " + name)
		}
		if c.runtime.json.isMissing(field.jsonKey, false) {
			return fmt.Errorf("invalid chain config: %w: %s must be declared explicitly when %w", ErrMissingForkSwitch, field.jsonKey, ErrBaseFeeBurnScheduled)
		}
	}
	for _, field := range chainConfigXDCSystemContractFields {
		if c.runtime.json.isMissing(field.jsonKey, false) {
			return fmt.Errorf("invalid chain config: %w: %s must be declared explicitly when %w", ErrMissingForkSwitch, field.jsonKey, ErrBaseFeeBurnScheduled)
		}
	}
	return nil
}

// String implements the fmt.Stringer interface, returning a string representation
// of ChainConfig.
func (c *ChainConfig) String() string {
	result := fmt.Sprintf("ChainConfig{ChainID: %v", c.ChainID)

	// Add block-based forks
	if c.HomesteadBlock != nil {
		result += fmt.Sprintf(", Homestead: %v", c.HomesteadBlock)
	}
	if c.TIP2019Block != nil {
		result += fmt.Sprintf(", TIP2019: %v", c.TIP2019Block)
	}
	if c.DAOForkBlock != nil {
		result += fmt.Sprintf(", DAOFork: %v", c.DAOForkBlock)
	}
	result += fmt.Sprintf(", DAOForkSupport: %v", c.DAOForkSupport)
	if c.EIP150Block != nil {
		result += fmt.Sprintf(", EIP150: %v", c.EIP150Block)
	}
	if c.EIP155Block != nil {
		result += fmt.Sprintf(", EIP155: %v", c.EIP155Block)
	}
	if c.EIP158Block != nil {
		result += fmt.Sprintf(", EIP158: %v", c.EIP158Block)
	}
	if c.ByzantiumBlock != nil {
		result += fmt.Sprintf(", Byzantium: %v", c.ByzantiumBlock)
	}
	if c.TIPSigningBlock != nil {
		result += fmt.Sprintf(", TIPSigning: %v", c.TIPSigningBlock)
	}
	if c.TIPRandomizeBlock != nil {
		result += fmt.Sprintf(", TIPRandomize: %v", c.TIPRandomizeBlock)
	}
	if c.TIPIncreaseMasternodesBlock != nil {
		result += fmt.Sprintf(", TIPIncreaseMasternodes: %v", c.TIPIncreaseMasternodesBlock)
	}
	if c.DenylistBlock != nil {
		result += fmt.Sprintf(", Denylist: %v", c.DenylistBlock)
	}
	if c.TIPNoHalvingMNRewardBlock != nil {
		result += fmt.Sprintf(", TIPNoHalvingMNReward: %v", c.TIPNoHalvingMNRewardBlock)
	}
	if c.TIPXDCXBlock != nil {
		result += fmt.Sprintf(", TIPXDCX: %v", c.TIPXDCXBlock)
	}
	if c.TIPXDCXLendingBlock != nil {
		result += fmt.Sprintf(", TIPXDCXLending: %v", c.TIPXDCXLendingBlock)
	}
	if c.TIPXDCXCancellationFeeBlock != nil {
		result += fmt.Sprintf(", TIPXDCXCancellationFee: %v", c.TIPXDCXCancellationFeeBlock)
	}
	if c.ConstantinopleBlock != nil {
		result += fmt.Sprintf(", Constantinople: %v", c.ConstantinopleBlock)
	}
	if c.PetersburgBlock != nil {
		result += fmt.Sprintf(", Petersburg: %v", c.PetersburgBlock)
	}
	if c.IstanbulBlock != nil {
		result += fmt.Sprintf(", Istanbul: %v", c.IstanbulBlock)
	}
	if c.TIPTRC21FeeBlock != nil {
		result += fmt.Sprintf(", TIPTRC21Fee: %v", c.TIPTRC21FeeBlock)
	}
	if c.TIPBaseFeeBurnBlock != nil {
		result += fmt.Sprintf(", TIPBaseFeeBurn: %v", c.TIPBaseFeeBurnBlock)
	}
	if c.BerlinBlock != nil {
		result += fmt.Sprintf(", Berlin: %v", c.BerlinBlock)
	}
	if c.LondonBlock != nil {
		result += fmt.Sprintf(", London: %v", c.LondonBlock)
	}
	if c.MergeBlock != nil {
		result += fmt.Sprintf(", Merge: %v", c.MergeBlock)
	}
	if c.ShanghaiBlock != nil {
		result += fmt.Sprintf(", Shanghai: %v", c.ShanghaiBlock)
	}
	if c.Gas50xBlock != nil {
		result += fmt.Sprintf(", Gas50x: %v", c.Gas50xBlock)
	}
	if c.Gas2500xBlock != nil {
		result += fmt.Sprintf(", Gas2500x: %v", c.Gas2500xBlock)
	}
	if c.TIPXDCXMinerDisableBlock != nil {
		result += fmt.Sprintf(", TIPXDCXMinerDisable: %v", c.TIPXDCXMinerDisableBlock)
	}
	if c.TIPXDCXReceiverDisableBlock != nil {
		result += fmt.Sprintf(", TIPXDCXReceiverDisable: %v", c.TIPXDCXReceiverDisableBlock)
	}
	if c.EIP1559Block != nil {
		result += fmt.Sprintf(", EIP1559: %v", c.EIP1559Block)
	}
	if c.CancunBlock != nil {
		result += fmt.Sprintf(", Cancun: %v", c.CancunBlock)
	}
	if c.DynamicGasLimitBlock != nil {
		result += fmt.Sprintf(", DynamicGasLimit: %v", c.DynamicGasLimitBlock)
	}
	if c.TIPFixedRewardBlock != nil {
		result += fmt.Sprintf(", TIPFixedReward: %v", c.TIPFixedRewardBlock)
	}
	if c.TIPUpgradePenaltyBlock != nil {
		result += fmt.Sprintf(", TIPUpgradePenalty: %v", c.TIPUpgradePenaltyBlock)
	}
	if c.TIPProportionalRewardBlock != nil {
		result += fmt.Sprintf(", TIPProportionalReward: %v", c.TIPProportionalRewardBlock)
	}
	if c.TIPValidatorOrderBlock != nil {
		result += fmt.Sprintf(", TIPValidatorOrder: %v", c.TIPValidatorOrderBlock)
	}
	if c.TIPRandomizeDisableBlock != nil {
		result += fmt.Sprintf(", TIPRandomizeDisable: %v", c.TIPRandomizeDisableBlock)
	}
	if c.TIPSignTxRulesBlock != nil {
		result += fmt.Sprintf(", TIPSignTxRules: %v", c.TIPSignTxRulesBlock)
	}
	if c.PragueBlock != nil {
		result += fmt.Sprintf(", Prague: %v", c.PragueBlock)
	}
	if c.OsakaBlock != nil {
		result += fmt.Sprintf(", Osaka: %v", c.OsakaBlock)
	}
	if c.AmsterdamBlock != nil {
		result += fmt.Sprintf(", Amsterdam: %v", c.AmsterdamBlock)
	}
	if c.TIPEpochHalvingBlock != nil {
		result += fmt.Sprintf(", TIPEpochHalving: %v", c.TIPEpochHalvingBlock)
	}
	if c.TIPFoundationWalletBlock != nil {
		result += fmt.Sprintf(", TIPFoundationWallet: %v", c.TIPFoundationWalletBlock)
	}
	if !c.TRC21IssuerSMC.IsZero() {
		result += fmt.Sprintf(", TRC21IssuerSMC: %s", c.TRC21IssuerSMC.Hex())
	}
	if !c.XDCXListingSMC.IsZero() {
		result += fmt.Sprintf(", XDCXListingSMC: %s", c.XDCXListingSMC.Hex())
	}
	if !c.RelayerRegistrationSMC.IsZero() {
		result += fmt.Sprintf(", RelayerRegistrationSMC: %s", c.RelayerRegistrationSMC.Hex())
	}
	if !c.LendingRegistrationSMC.IsZero() {
		result += fmt.Sprintf(", LendingRegistrationSMC: %s", c.LendingRegistrationSMC.Hex())
	}
	if c.Ethash != nil {
		result += fmt.Sprintf(", Ethash: %s", c.Ethash.String())
	}
	if c.Clique != nil {
		result += fmt.Sprintf(", Clique: %s", c.Clique.String())
	}
	if c.XDPoS != nil {
		result += fmt.Sprintf(", XDPoS: %s", c.XDPoS.String())
	}
	result += "}"
	return result
}

// Description returns a human-readable description of ChainConfig.
// NOTE: don't append "\n" to end
func (c *ChainConfig) Description() string {
	var engine string
	switch {
	case c.Ethash != nil:
		engine = c.Ethash.String()
	case c.XDPoS != nil:
		engine = c.XDPoS.Description(4)
	default:
		engine = "unknown"
	}
	var banner = "Chain configuration"
	if c.hasBuiltInGenesisOverride() {
		banner += " (custom override of built-in genesis)"
	}
	banner += ":\n"
	banner += fmt.Sprintf("  - ChainID:                     %-8v\n", c.ChainID)
	banner += fmt.Sprintf("  - Homestead:                   %-8v\n", c.HomesteadBlock)
	banner += fmt.Sprintf("  - TIP2019:                     %-8v\n", c.TIP2019Block)
	banner += fmt.Sprintf("  - DAO Fork:                    %-8v\n", c.DAOForkBlock)
	banner += fmt.Sprintf("  - DAO Support:                 %-8v\n", c.DAOForkSupport)
	banner += fmt.Sprintf("  - Tangerine Whistle (EIP 150): %-8v\n", c.EIP150Block)
	banner += fmt.Sprintf("  - Spurious Dragon (EIP 155):   %-8v\n", c.EIP155Block)
	banner += fmt.Sprintf("  - Byzantium:                   %-8v\n", c.ByzantiumBlock)
	banner += fmt.Sprintf("  - TIPSigning:                  %-8v\n", c.TIPSigningBlock)
	banner += fmt.Sprintf("  - TIPRandomize:                %-8v\n", c.TIPRandomizeBlock)
	banner += fmt.Sprintf("  - TIPIncreaseMasternodes:      %-8v\n", c.TIPIncreaseMasternodesBlock)
	banner += fmt.Sprintf("  - Denylist:                    %-8v\n", c.DenylistBlock)
	banner += fmt.Sprintf("  - TIPNoHalvingMNReward:        %-8v\n", c.TIPNoHalvingMNRewardBlock)
	banner += fmt.Sprintf("  - TIPXDCX:                     %-8v\n", c.TIPXDCXBlock)
	banner += fmt.Sprintf("  - TIPXDCXLending:              %-8v\n", c.TIPXDCXLendingBlock)
	banner += fmt.Sprintf("  - TIPXDCXCancellationFee:      %-8v\n", c.TIPXDCXCancellationFeeBlock)
	banner += fmt.Sprintf("  - Constantinople:              %-8v\n", c.ConstantinopleBlock)
	banner += fmt.Sprintf("  - Petersburg:                  %-8v\n", c.PetersburgBlock)
	banner += fmt.Sprintf("  - Istanbul:                    %-8v\n", c.IstanbulBlock)
	banner += fmt.Sprintf("  - TIPTRC21Fee:                 %-8v\n", c.TIPTRC21FeeBlock)
	banner += fmt.Sprintf("  - TIPBaseFeeBurn:              %-8v\n", c.TIPBaseFeeBurnBlock)
	banner += fmt.Sprintf("  - Berlin:                      %-8v\n", c.BerlinBlock)
	banner += fmt.Sprintf("  - London:                      %-8v\n", c.LondonBlock)
	banner += fmt.Sprintf("  - Merge:                       %-8v\n", c.MergeBlock)
	banner += fmt.Sprintf("  - Shanghai:                    %-8v\n", c.ShanghaiBlock)
	banner += fmt.Sprintf("  - Gas50x:                      %-8v\n", c.Gas50xBlock)
	banner += fmt.Sprintf("  - Gas2500x:                    %-8v\n", c.Gas2500xBlock)
	banner += fmt.Sprintf("  - TIPXDCXMinerDisable:         %-8v\n", c.TIPXDCXMinerDisableBlock)
	banner += fmt.Sprintf("  - TIPXDCXReceiverDisable:      %-8v\n", c.TIPXDCXReceiverDisableBlock)
	banner += fmt.Sprintf("  - EIP1559:                     %-8v\n", c.EIP1559Block)
	banner += fmt.Sprintf("  - Cancun:                      %-8v\n", c.CancunBlock)
	banner += fmt.Sprintf("  - DynamicGasLimit:             %-8v\n", c.DynamicGasLimitBlock)
	banner += fmt.Sprintf("  - TIPFixedReward:              %-8v\n", c.TIPFixedRewardBlock)
	banner += fmt.Sprintf("  - TIPUpgradePenalty:           %-8v\n", c.TIPUpgradePenaltyBlock)
	banner += fmt.Sprintf("  - TIPProportionalReward:       %-8v\n", c.TIPProportionalRewardBlock)
	banner += fmt.Sprintf("  - TIPFoundationWallet:         %-8v\n", c.TIPFoundationWalletBlock)
	banner += fmt.Sprintf("  - TIPValidatorOrder:           %-8v\n", c.TIPValidatorOrderBlock)
	banner += fmt.Sprintf("  - TIPRandomizeDisable:         %-8v\n", c.TIPRandomizeDisableBlock)
	banner += fmt.Sprintf("  - TIPSignTxRules:              %-8v\n", c.TIPSignTxRulesBlock)
	banner += fmt.Sprintf("  - Prague:                      %-8v\n", c.PragueBlock)
	banner += fmt.Sprintf("  - Osaka:                       %-8v\n", c.OsakaBlock)
	banner += fmt.Sprintf("  - Amsterdam:                   %-8v\n", c.AmsterdamBlock)
	banner += fmt.Sprintf("  - TIPEpochHalving:             %-8v\n", c.TIPEpochHalvingBlock)
	banner += fmt.Sprintf("  - TRC21IssuerSMC:              %-8s\n", c.TRC21IssuerSMC)
	banner += fmt.Sprintf("  - XDCXListingSMC:              %-8s\n", c.XDCXListingSMC)
	banner += fmt.Sprintf("  - RelayerRegistrationSMC:      %-8s\n", c.RelayerRegistrationSMC)
	banner += fmt.Sprintf("  - LendingRegistrationSMC:      %-8s\n", c.LendingRegistrationSMC)
	banner += fmt.Sprintf("  - Engine:                      %v", engine)
	return banner
}

// GatherForks gathers all the known forks and creates a sorted list of
// block number based forks.
func (c *ChainConfig) GatherForks() []uint64 {
	forksByBlock := make([]uint64, 0, len(chainConfigForkBlockFields)+1)
	ForEachChainConfigForkBlock(c, func(_ string, block *big.Int) {
		if block != nil {
			forksByBlock = append(forksByBlock, block.Uint64())
		}
	})
	// Nested fork switches are not discoverable by the reflection pass above and
	// must be appended manually when introduced.
	if c.XDPoS != nil && c.XDPoS.V2 != nil && c.XDPoS.V2.SwitchBlock != nil {
		forksByBlock = append(forksByBlock, c.XDPoS.V2.SwitchBlock.Uint64())
	}
	slices.Sort(forksByBlock)

	// Deduplicate fork identifiers applying multiple forks
	forksByBlock = slices.Compact(forksByBlock)
	// Skip any forks in block 0, that's the genesis ruleset
	if len(forksByBlock) > 0 && forksByBlock[0] == 0 {
		forksByBlock = forksByBlock[1:]
	}
	return forksByBlock
}

// ActiveForks returns the list of active forks at the given block height.
// The returned list is sorted in ascending ASCII order.
func (c *ChainConfig) ActiveForks(block *big.Int) []string {
	activeForks := make([]string, 0, 40)
	if c.IsAmsterdam(block) {
		activeForks = append(activeForks, "Amsterdam")
	}
	if c.IsBerlin(block) {
		activeForks = append(activeForks, "Berlin")
	}
	if c.IsByzantium(block) {
		activeForks = append(activeForks, "Byzantium")
	}
	if c.IsCancun(block) {
		activeForks = append(activeForks, "Cancun")
	}
	if c.IsConstantinople(block) {
		activeForks = append(activeForks, "Constantinople")
	}
	if c.IsDAOFork(block) {
		activeForks = append(activeForks, "DAO")
	}
	if c.IsDenylist(block) {
		activeForks = append(activeForks, "Denylist")
	}
	if c.IsDynamicGasLimit(block) {
		activeForks = append(activeForks, "DynamicGasLimit")
	}
	if c.IsEIP1559(block) {
		activeForks = append(activeForks, "EIP1559")
	}
	if c.IsEIP158(block) {
		activeForks = append(activeForks, "EIP158")
	}
	if c.IsGas2500x(block) {
		activeForks = append(activeForks, "Gas2500x")
	}
	if c.IsGas50x(block) {
		activeForks = append(activeForks, "Gas50x")
	}
	if c.IsHomestead(block) {
		activeForks = append(activeForks, "Homestead")
	}
	if c.IsIstanbul(block) {
		activeForks = append(activeForks, "Istanbul")
	}
	if c.IsLondon(block) {
		activeForks = append(activeForks, "London")
	}
	if c.IsMerge(block) {
		activeForks = append(activeForks, "Merge")
	}
	if c.IsOsaka(block) {
		activeForks = append(activeForks, "Osaka")
	}
	if c.IsPetersburg(block) {
		activeForks = append(activeForks, "Petersburg")
	}
	if c.IsPrague(block) {
		activeForks = append(activeForks, "Prague")
	}
	if c.IsShanghai(block) {
		activeForks = append(activeForks, "Shanghai")
	}
	if c.IsEIP155(block) {
		activeForks = append(activeForks, "SpuriousDragon")
	}
	if c.IsTIP2019(block) {
		activeForks = append(activeForks, "TIP2019")
	}
	if c.IsTIPBaseFeeBurn(block) {
		activeForks = append(activeForks, "TIPBaseFeeBurn")
	}
	if c.IsTIPEpochHalving(block) {
		activeForks = append(activeForks, "TIPEpochHalving")
	}
	if c.IsTIPFixedReward(block) {
		activeForks = append(activeForks, "TIPFixedReward")
	}
	if c.IsTIPFoundationWallet(block) {
		activeForks = append(activeForks, "TIPFoundationWallet")
	}
	if c.IsTIPIncreaseMasternodes(block) {
		activeForks = append(activeForks, "TIPIncreaseMasternodes")
	}
	if c.IsTIPNoHalvingMNReward(block) {
		activeForks = append(activeForks, "TIPNoHalvingMNReward")
	}
	if c.IsTIPProportionalReward(block) {
		activeForks = append(activeForks, "TIPProportionalReward")
	}
	if c.IsTIPRandomize(block) {
		activeForks = append(activeForks, "TIPRandomize")
	}
	if c.IsTIPRandomizeDisable(block) {
		activeForks = append(activeForks, "TIPRandomizeDisable")
	}
	if c.IsTIPSignTxRules(block) {
		activeForks = append(activeForks, "TIPSignTxRules")
	}
	if c.IsTIPSigning(block) {
		activeForks = append(activeForks, "TIPSigning")
	}
	if c.IsTIPTRC21Fee(block) {
		activeForks = append(activeForks, "TIPTRC21Fee")
	}
	if c.IsTIPUpgradePenalty(block) {
		activeForks = append(activeForks, "TIPUpgradePenalty")
	}
	if c.IsTIPValidatorOrder(block) {
		activeForks = append(activeForks, "TIPValidatorOrder")
	}
	if c.IsTIPXDCX(block) {
		activeForks = append(activeForks, "TIPXDCX")
	}
	if c.IsTIPXDCXCancellationFee(block) {
		activeForks = append(activeForks, "TIPXDCXCancellationFee")
	}
	if c.IsTIPXDCXLending(block) {
		activeForks = append(activeForks, "TIPXDCXLending")
	}
	if c.IsTIPXDCXMiner(block) {
		activeForks = append(activeForks, "TIPXDCXMiner")
	}
	if c.IsTIPXDCXReceiver(block) {
		activeForks = append(activeForks, "TIPXDCXReceiver")
	}
	if c.IsEIP150(block) {
		activeForks = append(activeForks, "TangerineWhistle")
	}
	if c.IsXDCxDisable(block) {
		activeForks = append(activeForks, "XDCxDisable")
	}
	if c.IsXDPoSV2(block) {
		activeForks = append(activeForks, "XDPoSV2")
	}
	return activeForks
}

// ActiveSystemContracts returns the currently active system contracts at the
// given block height.
func (c *ChainConfig) ActiveSystemContracts(block uint64) map[string]common.Address {
	active := make(map[string]common.Address)
	blockNum := new(big.Int).SetUint64(block)
	add := func(name string, addr common.Address) {
		if !addr.IsZero() {
			active[name] = addr
		}
	}
	// MASTERNODE_VOTING_SMC and BLOCK_SIGNERS are XDPoS-specific and have no
	// dedicated config address fields. The XDPoS config is the local signal
	// that this chain actually deploys them, whereas the other entries below
	// are already gated by their own fork helpers or configured addresses.
	if c.XDPoS != nil {
		add("MASTERNODE_VOTING_SMC", common.MasternodeVotingSMCBinary)
	}
	if c.XDPoS != nil && !c.IsTIPSigning(blockNum) {
		add("BLOCK_SIGNERS", common.BlockSignersBinary)
	}
	if c.IsTIPRandomize(blockNum) {
		add("RANDOMIZE_SMC", common.RandomizeSMCBinary)
	}
	if c.IsTIPXDCX(blockNum) {
		add("XDCX_LISTING_SMC", c.XDCXListingSMC)
		add("RELAYER_REGISTRATION_SMC", c.RelayerRegistrationSMC)
	}
	if c.IsTIPXDCXLending(blockNum) {
		add("LENDING_REGISTRATION_SMC", c.LendingRegistrationSMC)
	}
	if c.IsTIPXDCXReceiver(blockNum) {
		add("XDCX_ADDRESS", common.XDCXAddrBinary)
		add("TRADING_STATE_ADDRESS", common.TradingStateAddrBinary)
		add("XDCX_LENDING_ADDRESS", common.XDCXLendingAddressBinary)
		add("XDCX_LENDING_FINALIZED_TRADE_ADDRESS", common.XDCXLendingFinalizedTradeAddressBinary)
	}
	if c.IsTIPTRC21Fee(blockNum) {
		add("TRC21_ISSUER_SMC", c.TRC21IssuerSMC)
	}
	if c.IsPrague(blockNum) {
		active["HISTORY_STORAGE_ADDRESS"] = HistoryStorageAddress
	}
	return active
}
