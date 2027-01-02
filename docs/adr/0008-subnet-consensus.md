---
status: proposed
---

# Run XDC subnets on the v2 engine behind `XDPoS.isSubnet`

## Context

XDC subnets ran on XinFinOrg/XDC-Subnet, a fork of this client taken in March
2024 that has since drifted by thousands of commits. Nethermind has since added
a subnet engine (`XDPoSSubnet`, `src/Nethermind/Nethermind.Xdc/*Subnet*`), and
subnet deployments mix the two clients. Running subnets from this repository
removes the fork, provided this client follows the subnet rules closely enough
to share a subnet with Nethermind nodes and to feed the subnet checkpoint
contracts, which parse subnet headers by position.

Only new subnets are in scope: there is no existing subnet chain to replay.

## Decision

**A chain config flag selects the rules.** `XDPoS.isSubnet` makes the v2
engine apply the subnet rules from genesis; `BlockConsensusVersion` reports v2
for every block of a subnet, the genesis included, so the v1 engine never sees
one. The flag is part of the stored config: the semantic equality, the config
digest and the compatibility check cover it, so a stored chain cannot change
it. Subnet configs are not backfilled from the built-in networks.
`params.checkSubnetConfig` rejects the configs the rules cannot run on: v2 not
from genesis, `gap < 2` or `epoch - gap < 2`, EIP-1559 or post-Shanghai forks
on, halving or tiered rewards, `tipValidatorOrderBlock` not 0, no masternode
cap.

**The subnet rules branch inside `engine_v2`.** They live in
`engine_v2/subnet.go` and are reached from a few branch points: epoch
detection and numbering, the masternode calculation, `Prepare`, `verifyHeader`
and the epoch switch info. A separate engine package would have duplicated
some 5000 lines that change upstream every week. Mainnet code paths are
unchanged when the flag is off, which the existing engine tests check.

**The masternode rules are the XDPoS ones, with the validator order enforced
from genesis.** Where the other subnet clients differ:

- the epoch switch `validators` are compared with the computed masternodes in
  exact order (`slices.Equal`): `checkSubnetConfig` requires
  `TIPValidatorOrderBlock` to be 0 and `validatorsMatch` enforces exact order
  on subnets from genesis. This keeps a proposer (or a non-leader placing
  itself at the current leader index) from choosing the next epoch's leader
  schedule. Nethermind applies the same rule up to release 2.3.0; its later
  versions compare the lists as sets unless the chainspec schedules
  `TipValidatorOrder` (NethermindEth/nethermind#16733, #17271). XDC-Subnet
  always compares them as sets. Honest producers of all three write the
  candidate order, so only a reordered list is judged differently;
- the masternode cap is the v2 config's `maxMasternodes`, as on mainnet and in
  Nethermind (XDC-Subnet hardcodes 108, which is what the generator's genesis
  should set).

All three clients order equal-stake candidates the same way:
`utils.SortMasternodesByStakeDesc`, XDC-Subnet's frozen `common/sort` copy and
Nethermind's `XdcSort` are the same algorithm.

**The header layout is chosen per header.** Subnet headers must hash and travel
in the subnet RLP layout (address lists, `nextValidators`, no base fee), while
the rest of the client keeps the legacy layout. `types.Header` gains
`NextValidators` and a non-serialized `Subnet` flag; its `EncodeRLP` picks the
layout from the flag, and `DecodeRLP` recognizes a subnet header by its 17th
item being a list, so headers from peers and from the database carry their
layout with them. `Header.MarshalJSON` and `Header.UnmarshalJSON` apply the
matching JSON rule: subnet headers serialize `validators`, `nextValidators`, and
`penalties` as JSON address arrays (omitting `baseFeePerGas`), and unmarshaling
address arrays restores `Header.Subnet = true`, so `newHeads` subscriptions and
`ethclient` clients compute the same subnet hash. The engine sets the flag on
the headers it prepares and rejects headers whose layout does not match the
chain. A process-wide switch would have been simpler but untestable alongside
mainnet code in one process.

**Penalties are computed at the gap block, through the engine.** Core derives
the snapshot of every gap block through `XDPoS_v2.BuildGapSnapshot`, which on a
subnet reads the subnet validator contract (candidates at slot 7) and runs the
subnet penalty hook over the blocks before the gap block. Every path that
derives a snapshot goes through it: block import, reorg, head adoption and the
startup repair. Fast sync, which has no bodies for that epoch yet, takes the
penalties from the block after the gap block.

**Snapshots are looked up by the gap block hash.** The block after a gap block
is checked against the snapshot of its parent by hash, as Nethermind does, so a
fork at the gap block verifies against its own gap block. A gap block that is
not canonical has no stored snapshot; it is derived from its state, which the
header verification reader now opens through the chain it wraps.

## Consequences

- The downloader splits canonical batches after each gap block, so normal
  canonical sync does not pause per epoch. An unsplit batch import holding both
  a gap block and the block after it stops at the latter with the local
  `ErrGapSnapshotUnavailable`, keeps the blocks before it, and resumes on the
  next import.
- The subnet fields (`nextValidators` and `penalties`) of the block after a gap
  block are only compared with the local gap snapshot on full verification.
- The penalty constants (one block, MergeSignRange 15, RangeReturnSigner 150)
  are fixed on a subnet, as in the other subnet clients.
- The block after a gap block publishes all next-epoch candidates and penalties
  within `Header.SanityCheck`'s 20 KiB per-field cap (`types.MaxHeaderAddresses`
  = 1,024 addresses). Both snapshot paths enforce that same bound and fail
  loudly (`ErrTooManySubnetCandidates` / `ErrTooManySubnetPenalties`) instead of
  producing an unrelayable header, so subnets operate with at most 1,024
  registered candidates. The subnet validator contract does not enforce that
  cap: its constructor takes any genesis candidate list, and `propose` is
  limited to grand masters but not by count. Keeping the candidate set within
  the cap is therefore an operating rule for the genesis and for grand masters.
  A gap block above it stops the chain there with the error above.
- The image starts a subnet node from the environment of the XDC-Subnet image,
  so the subnet generator can deploy this client as is.
