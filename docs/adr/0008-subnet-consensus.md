---
status: proposed
---

# Unified XDC Subnet Consensus on Mainnet Headers (Option B)

## Context

XDC subnets historically ran on `XinFinOrg/XDC-Subnet`, a fork taken in March
2024 that uses a custom 19-field subnet RLP header layout (address lists for
`validators`, `nextValidators`, and `penalties`, with no `baseFee` field) and
publishes the gap-block snapshot in the block immediately following the gap
block (`gap+1`). Because that custom RLP header omits `baseFee`, any subnet
using it stays frozen at Shanghai and cannot activate EIP-1559, `TIPBaseFeeBurn`,
Cancun, Prague, Osaka, or Amsterdam. Maintaining a dual header codec also
introduces `Header.Subnet` state-tracking complexity across RLP decoding, JSON
RPC, `eth_subscribe("newHeads")`, `eth_simulateV1`, and Go `ethclient`.

Only new subnets are in scope: there is no legacy subnet chain to replay, and
downstream subnet components (`XDC-CSC`, `XDC-Relayer`, Nethermind,
`Subnet-Deployment`, and `subnet-stats-service`) can be updated against a
unified header contract.

## Decision

**Unified mainnet header RLP and JSON.** Subnets use the standard XDPoS mainnet
`types.Header` RLP and JSON layout (`validators`, `validator`, and `penalties`
as packed 20-byte-per-address byte strings / `hexutil.Bytes`, plus optional
`baseFee` / `baseFeePerGas`). There is no `Header.Subnet` flag, no
`Header.NextValidators` field, no custom subnet RLP decoder, and no `gap+1`
publication block. Go `ethclient`, `SubscribeNewHead`, `eth_simulateV1`, and
all modern EVM forks (`EIP-1559`, `TIPBaseFeeBurn`, `Cancun`, `Prague`,
`Osaka`, `Amsterdam`) work natively on subnets from genesis.

**A chain config flag selects the Option B subnet consensus rules.**
`XDPoS.isSubnet` runs the v2 engine from genesis (`BlockConsensusVersion`
returns v2 for every block, genesis included, with `V2.SwitchBlock == 0` and
`V2.SwitchEpoch == 0`). The flag is covered by semantic config equality, the
config digest, and `CheckCompatible`. Subnet configs are never
backfilled from Localnet defaults (`core/genesis.go`), and genesis `BaseFee` is
preserved when `EIP1559Block == 0`. `params.checkSubnetConfig` enforces:

- `V2.SwitchBlock == 0` and `V2.SwitchEpoch == 0`;
- `1 <= Gap <= Epoch - 2` (on top of ADR-0003's `0 < Gap < Epoch`), so the
  first gap block `Epoch - Gap` is at height `>= 2` and at least block 1 is
  mined before the first penalty walk;
- modern EVM forks (`EIP-1559`, `TIPBaseFeeBurn`, `Cancun`, `Prague`, `Osaka`,
  `Amsterdam`) are allowed and validated by standard `checkConfigForkOrder`;
- `TIPSigningBlock == 0`, as legacy subnets hardcode it: every signing
  transaction counts from genesis, so the penalty and reward hooks never read
  receipts or depend on the signing-tx cache;
- `TIPValidatorOrderBlock == 0`, so full verification and the fast-sync pivot
  check compare epoch-switch validators in exact order from genesis;
- flat legacy masternode rewards (`TIPNoHalvingMNRewardBlock == 0`, tiered
  reward and epoch-halving forks unset);
- positive `MaxMasternodes` on every v2 runtime config.

**Option B subnet consensus rules inside `engine_v2`.** Subnets retain their
proven block-numbered epoch schedule and gap-block penalty mechanics while
publishing results in standard epoch-switch headers:

- **Block-numbered epochs:** block `n` is an epoch switch whenever
  `n % Epoch == 0`, opening epoch `n / Epoch`, regardless of skipped HotStuff
  rounds.
- **Slot-7 validator contract:** `statedb.GetSubnetCandidates()` reads the
  candidates array at storage slot 7 (preserving the permissioned grandmaster
  `XDCValidator` contract and existing genesis tooling).
- **Gap-block penalty hook (`eth/hooks/engine_v2_subnet_hooks.go`):** at every
  gap block (`n % Epoch == Epoch - Gap`), `BuildGapSnapshot` snapshots slot-7
  candidates sorted by stake and runs `HookPenalty` over the preceding epoch
  (`MinimunMinerBlockPerEpoch`, `MergeSignRange = 15`,
  `RangeReturnSigner = 150`). Because penalties are published in epoch-switch
  headers, carry-over reads `header.Penalties` from the current epoch's epoch
  switch block (`isEpochSwitch`) rather than `gap+1`.
- **Epoch-switch publication:** at each epoch switch (`n % Epoch == 0`,
  `n > 0`), `Prepare` and `verifyHeader` use the standard mainnet paths to
  populate and verify both `header.Validators` (candidates minus penalties in
  candidate order, capped at `MaxMasternodes`, which must match the computed
  list in exact order so the header cannot choose the leader order) and
  `header.Penalties` (the complete active penalty set from the gap snapshot).
  Non-epoch-switch blocks must have empty `Validators` and `Penalties`.
- **Snapshots keyed by gap block hash:** `subnetGapSnapshotForEpochSwitch`
  walks parent links from the epoch switch back to its preceding gap block and
  loads or derives the snapshot by hash, so competing forks spanning a gap
  block and epoch switch verify against their own gap state. The reduced check
  header import runs compares `Validators` and `Penalties` with a stored
  snapshot only; it never derives one, which would open state and read bodies.
- **Startup, CLI import, and fast sync:** on a subnet, consensus v2 hooks are
  attached before `SetHead` rollback and `engine.Initial()` (`RepairGapSnapshots`) in
  `eth/backend.go` and for writable CLI imports in `cmd/utils/flags.go`;
  on a subnet, `cmd/utils.ImportChain` and `eth/api_admin.ImportChain` advance past
  `ErrGapSnapshotUnavailable` boundaries when a single import batch spans both
  a gap block and its epoch switch. Fast sync (`eth/downloader/downloader.go`)
  populates gap-pivot penalties from the epoch switch header when
  `gap + Gap <= pivot`, and otherwise derives them via `BuildGapSnapshot` from
  the blocks and receipts already committed below the pivot.
- **EVM `StaticCall` parity:** `core/vm/evm.go` enables EIP-161 empty-account
  touch and EIP-214 `readOnly` enforcement whenever `IsSubnet()` is active,
  even if `TIPXDCXCancellationFeeBlock` is omitted.

## Consequences

- **Full EVM parity:** new subnets can activate EIP-1559, `TIPBaseFeeBurn`,
  Cancun, Prague, Osaka, and Amsterdam from block 0 with zero custom header
  code.
- **Native client & RPC compatibility:** `ethclient`, `SubscribeNewHead`,
  `eth_simulateV1`, and standard Ethereum tooling work out of the box without
  custom JSON codecs or `Subnet` header flags.
- **Coordinated downstream migration:** `XDC-CSC`, `XDC-Relayer`, Nethermind
  (`XDPoSSubnet`), `Subnet-Deployment`, and `subnet-stats-service` must adopt
  the unified mainnet header RLP/JSON contract documented in
  [docs/xdc/subnet.md](../xdc/subnet.md) before running mixed Go + Nethermind
  or parent-chain checkpointing deployments.
- **Legacy reference preserved:** branch `demo-subnet-consensus` (PR #3038)
  remains untouched as historical reference for the legacy 19-field subnet RLP
  approach.
