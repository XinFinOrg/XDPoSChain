# Upgrade Notes

This document summarizes the current startup rules for `genesis` and `ChainConfig` in XDPoSChain:

- how single-binary startup now selects the target network at runtime
- how the node distinguishes built-in networks, Localnet, and custom networks
- which missing fields can be backfilled for each class
- when a resolved `ChainConfig` is written back to the database
- how the node reacts to an incompatible stored config via `--chain-config-mismatch-policy`
- how to upgrade `ChainConfig` to add a future fork without changing the canonical genesis block

## Operator Migration: Single Binary, Runtime Network Selection

The network-specific constant files `constants.mainnet.go`, `constants.testnet.go`, `constants.devnet.go`, and `constants.local.go` have been removed from the startup path. Operators should now assume a single `XDC` binary and select the target network at runtime.

Impact for existing automation:

- Do not keep separate service definitions, container entrypoints, or wrapper scripts that select a different binary or compile-time constant set per network.
- Update each startup command so the network choice is explicit in the CLI flags or in the `genesis.json` used for initialization.
- Treat this as an operator-visible migration, not an internal refactor. A restart on the new binary must still select the same effective network as before.

Built-in network selection now maps to the following runtime choices:

- Mainnet:
  - Startup: `XDC --mainnet ...`.
  - Equivalent alias `--xinfin`.
  - If `--networkid` is omitted, startup uses chain ID `50` and the built-in mainnet genesis.
- Testnet:
  - Startup: `XDC --testnet ...`.
  - Equivalent alias `--apothem`.
  - If `--networkid` is omitted, startup uses chain ID `51` and the built-in testnet genesis.
- Devnet:
  - Startup: `XDC --devnet ...`.
  - If `--networkid` is omitted, startup uses chain ID `551` and the built-in devnet genesis.
- Localnet:
  - Startup: explicit `genesis.json` plus `XDC --datadir <datadir> init /path/to/genesis.json`, then `XDC --datadir <datadir> --networkid 5151 ...`.
  - There is no dedicated `--localnet` flag.
  - Localnet is identified from the resolved config by `ChainID == 5151`.

Practical migration rules:

1. For built-in Mainnet, Testnet, and Devnet, replace any old per-network binary selection with the matching runtime flag on `XDC`.
2. For Localnet, custom, and private deployments, keep the authoritative `genesis.json` under operator control and initialize the data directory explicitly before normal startup.
3. `--networkid 50`, `--networkid 51`, and `--networkid 551` still map to the built-in network profiles at runtime, but using `--mainnet`, `--testnet`, or `--devnet` is clearer for operational scripts and service files.
4. `--networkid 5151` does not create a built-in Localnet genesis on an empty data directory. On first initialization, or whenever metadata must be repaired, you still need an explicit writable path with the matching `genesis.json`.

Minimal command migration examples:

```bash
# Mainnet
XDC --datadir <datadir> --mainnet <other flags>

# Testnet
XDC --datadir <datadir> --testnet <other flags>

# Devnet
XDC --datadir <datadir> --devnet <other flags>

# Localnet or any custom/private network
XDC --datadir <datadir> init /path/to/genesis.json
XDC --datadir <datadir> --networkid 5151 <other flags>
```

If an operator script previously inferred the network only from which constant file or binary variant was present, that script now needs an explicit runtime branch. The required branch point is:

- built-in networks: add the matching built-in flag
- Localnet/custom networks: pass the authoritative `genesis.json` on writable initialization and use the intended chain ID on normal startup

## Network Classification

The node classifies the effective startup config in the following order:

| Class                     | How it is identified                                                                                | Notes                                                                                                                                                     |
| ------------------------- | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Built-in network          | Genesis hash matches mainnet, testnet, or devnet                                                    | Bundled config remains the canonical source for that hash unless the data directory was explicitly initialized as a trusted same-hash custom override.    |
| Localnet                  | `ChainID == 5151`                                                                                   | Localnet uses `params.LocalnetChainConfig` as its full backfill source even when the genesis hash is not a built-in hash.                                 |
| Custom network            | Genesis hash is not built-in and `ChainID` is not Localnet                                          | Custom configs keep explicit values authoritative and only receive the narrow custom compatibility backfill.                                              |
| Same-hash custom override | Genesis hash matches a built-in network, but the data directory carries a persisted override marker | This is still a custom chain for that data directory. The override marker is what distinguishes it from an ordinary built-in network using the same hash. |

## Backfill Rules

Backfill only applies to fields that are actually missing. Explicit `0`, `false`, `null`, or zero-address values remain authoritative and are not overwritten. However, a zero address is only treated as an explicit override for backfill purposes. If validation requires a system-contract address to be set, the config may still be rejected instead of accepting the zero address as a usable value.

`BackfillMissingFieldsFrom` uses strict JSON-key presence when the config came from `UnmarshalJSON`. In that case, an explicit value such as `"berlinBlock": 0` or `"pragueBlock": null` is preserved because the key is present in the original JSON. If a `ChainConfig` is constructed directly in Go code, or through a helper that never populated JSON presence metadata, the compatibility fallback degrades to treating `nil` pointers and zero values as missing. That fallback is intentional for legacy callers, but it means `nil` on a fork-block pointer is interpreted as "missing", not as "this fork is intentionally absent".

Presence tracking is not uniform across every field class. Use the list below when deciding whether omission, `null`, `0`, `false`, or a zero address will be preserved during backfill.

- Top-level `*big.Int` fork pointers
  - Examples: `berlinBlock`, `pragueBlock`, `tip2019Block`
  - JSON-backed configs: yes. `0` and `null` are both preserved because the JSON key is tracked.
  - After `CloneForBackfill` on programmatic configs: yes. Any non-`nil` pointer is treated as explicit, including `big.NewInt(0)`.
  - Backfill meaning: `*big.Int(0)` means "active from genesis"; `nil` means missing when no JSON presence is available.

- Top-level consensus-engine pointers
  - Examples: `ethash`, `clique`, `XDPoS`
  - JSON-backed configs: yes.
  - After `CloneForBackfill` on programmatic configs: yes.
  - Backfill meaning: `nil` means missing, non-`nil` means explicit.

- Top-level system-contract addresses
  - Examples: `trc21IssuerSMC`
  - JSON-backed configs: yes. A JSON zero address is preserved as an explicit override.
  - After `CloneForBackfill` on programmatic configs: partially. Only non-zero addresses can be inferred as present.
  - Backfill meaning: zero address is authoritative only when JSON key presence was captured.

- Top-level booleans
  - Examples: `daoForkSupport`
  - JSON-backed configs: yes.
  - After `CloneForBackfill` on programmatic configs: partially. `true` is inferrable; `false` needs JSON presence unless related fork context already proves intent.
  - Backfill meaning: without presence tracking, `false` falls back to "missing".

- XDPoS scalar numerics
  - Examples: `period`, `epoch`, `reward`, `maxMasternodesV2`
  - JSON-backed configs: yes.
  - After `CloneForBackfill` on programmatic configs: partially. Non-zero values are inferrable; zero needs JSON presence.
  - Backfill meaning: without presence tracking, zero falls back to "missing".

- XDPoS addresses
  - Examples: `foundationWalletAddr`, `newFoundationWalletAddr`
  - JSON-backed configs: yes. A JSON zero address is preserved as an explicit override, and a declared zero `newFoundationWalletAddr` is written back even though the field is otherwise omitted when zero.
  - After `CloneForBackfill` on programmatic configs: partially. Only non-zero addresses can be inferred as present.
  - Backfill meaning: zero address is authoritative only when JSON key presence was captured.

- XDPoS boolean
  - Examples: `SkipV1Validation`
  - JSON-backed configs: yes.
  - After `CloneForBackfill` on programmatic configs: yes for `CloneForBackfill`; it explicitly tracks this field even when `false`.
  - Backfill meaning: `false` stays authoritative once tracked.

- V2 scalar numerics and floats
  - Examples: `switchRound`, `timeoutPeriod`, `certificateThreshold`, `base`
  - JSON-backed configs: yes.
  - After `CloneForBackfill` on programmatic configs: partially. Non-zero values are inferrable; zero needs JSON presence.
  - Backfill meaning: without presence tracking, zero falls back to "missing".

- Nested pointer fields
  - Examples: `XDPoS.v2.switchBlock`, `XDPoS.v2.config`, `XDPoS.v2.expTimeoutConfig`
  - JSON-backed configs: yes.
  - After `CloneForBackfill` on programmatic configs: yes for non-`nil` pointers or populated nested structs.
  - Backfill meaning: `nil` stays authoritative only when the containing JSON key was present.

- Container fields with entry-level limits
  - Examples: `XDPoS.v2.allConfigs`
  - JSON-backed configs: container presence is tracked, and explicit `allConfigs[round]: null` entries are preserved once decoded into the map.
  - After `CloneForBackfill` on programmatic configs: container presence is tracked when the map is non-empty, but per-entry scalar zero values still rely on each nested config's own tracking.
  - Backfill meaning: backfill only adds missing map keys; it does not overwrite an existing key whose value is `null`.

The practical rule is: if a field needs to distinguish "explicit zero/false/null" from "missing", prefer JSON input or call `CloneForBackfill` before hydration. For pointer-valued fork fields, `CloneForBackfill` is sufficient to preserve the `*big.Int(0)` vs `nil` distinction.

| Class                     | Backfill source                                                          | What is backfilled                                                                                                                                                                                                                                                                                                                                                                |
| ------------------------- | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Built-in network          | Matching bundled config for that genesis hash                            | Full missing-field backfill through `BackfillMissingFieldsFrom`. This includes all supported built-in fork fields, system-contract addresses, and XDPoS fields.                                                                                                                                                                                                                   |
| Localnet                  | `params.LocalnetChainConfig`                                             | Full missing-field backfill through `BackfillMissingFieldsFrom`.                                                                                                                                                                                                                                                                                                                  |
| Custom network            | `params.LocalnetChainConfig`                                             | Narrow compatibility backfill through `BackfillCustomMigratedFieldsFrom`; the fields it covers are listed below.                                                                                                                                                                                                                                                                  |
| Same-hash custom override | Matching bundled config for that genesis hash                            | The chain remains custom for restart purposes, but backfill keys on the genesis hash, so it receives the same full `BackfillMissingFieldsFrom` hydration as the built-in network: every field its config omits is copied from the bundled config, including fork switches and XDPoS fields that a later release adds. Declare each fork switch explicitly, with `null` for one that stays off, to keep a built-in schedule out. |

For ordinary custom XDPoS networks, the narrow backfill covers:

- migrated top-level XDC fork fields moved into `ChainConfig`
- migrated system-contract addresses
- `XDPoS.MaxMasternodesV2`

It does not backfill later-added fork switches or other nested XDPoS fields.

Operational note for custom/private networks:

- The default compatibility source for custom-network hydration is still `params.LocalnetChainConfig`.
- Startup keeps the custom path narrow, but any caller that directly runs `BackfillMissingFieldsFrom(params.LocalnetChainConfig)` on an incomplete custom config will inherit whatever Localnet defaults were omitted from that config.
- The node now emits a `WARN` listing the auto-filled fields when this custom-Localnet fallback happens through `BackfillMissingFieldsFrom`.
- To disable this behavior, declare every fork field explicitly in your custom chain config instead of relying on omission. Use `null` to disable a pointer-based fork, and `0` or another block number only when that activation is intentional.

Fork declaration requirement:

- Every chain config should now declare each fork switch explicitly, including `pragueBlock`, `osakaBlock` and `amsterdamBlock`.
- Use `null` to keep a fork disabled, or `0` (active from genesis) or a positive integer to schedule activation.
- Do not rely on omission as a long-term configuration strategy. Legacy built-in and Localnet configs can still have a missing `pragueBlock` hydrated from their bundled backfill source through `BackfillMissingFieldsFrom`, but custom-network hydration does not inherit later-added fork switches automatically, and `amsterdamBlock` sits in the same built-in backfill set as `pragueBlock`.

## When a New ChainConfig Is Written to the Database

The node does not rewrite the database on every startup.

1. On an empty database, first initialization writes the resolved `ChainConfig` after startup hydration and validation.
2. On an existing database, ordinary startup compares the stored config and the new effective config after clearing JSON field-presence metadata.
3. If the two effective configs are semantically identical, startup does not rewrite the stored chain-config blob just because runtime backfill filled omitted fields in memory.
4. If the new effective config is semantically different and compatibility checks pass, the node writes the new resolved `ChainConfig` to the database.

In this context, "semantically different" means the two configs differ after ignoring JSON field-presence tracking. In other words, field omission alone is not treated as a meaningful change if the resolved values are the same.

Additional notes:

- For built-in networks, adding a new future fork in `params/config.go` does not automatically rewrite an existing stored built-in `ChainConfig` during an ordinary restart if runtime hydration already makes the effective config match the bundled config. If the effective configs do differ, the mismatch policy decides whether the bundled config is adopted; see the built-in drift section below.
- For same-hash custom chains, first explicit initialization can also persist a chain-config override marker for that data directory.

## Chain Config Mismatch Policy (`--chain-config-mismatch-policy`)

When startup resolves a runtime `ChainConfig` that is incompatible with the stored config, `SetupGenesisBlock` / `LoadChainConfigWithCompat` return a non-nil `ConfigCompatError`. How the node reacts to that error is now controlled by an explicit startup policy instead of an unconditional rewind.

Set the policy with the `--chain-config-mismatch-policy` flag (or the `ChainConfigMismatchPolicy` field in the TOML config). Supported values:

- `exit` (default)
  - Behavior on mismatch: abort startup with an error; the database is not modified.
  - Writable mode: startup fails, no rewind, no write.
  - Readonly mode: startup fails, no write.

- `rewind-and-update`
  - Behavior on mismatch: rewind the head to `compatErr.RewindTo`, then persist the new chain config.
  - Writable mode: rewinds and writes the resolved config.
  - Readonly mode: refuses to open (`readonly blockchain open requires config rewind`).

- `update-config-only`
  - Risk level: high risk (`may cause state/consensus divergence; expert use only`).
  - Behavior on mismatch: persist the new chain config without rewinding the head.
  - Writable mode: writes the resolved config, no rewind.
  - Readonly mode: refuses to open (`readonly blockchain open requires config update`).

- `ignore-mismatch`
  - Risk level: high risk (`may cause state/consensus divergence; expert use only`).
  - Behavior on mismatch: keep running with the in-memory config; do not rewind and do not write.
  - Writable mode: runs; mismatch recurs on next restart.
  - Readonly mode: runs read-only with no database writes.

Built-in drift (same genesis hash, same chain ID):

A stored built-in config that no longer equals the bundled one (for example a fork schedule from a previous release) is not a `ConfigCompatError` while every changed fork stays above the head, but the policy still applies:

- `exit`: startup stops, and the error names the two ways forward. This applies when the head is above block 0 or no genesis is supplied; with the head still at block 0 and a genesis supplied (for example `XDC init` on a genesis-only data directory), the stored drift is repaired and persisted instead, because no imported block can depend on the stale schedule.
- `rewind-and-update` / `update-config-only`: adopt the bundled config. Writable startup persists it; readonly startup uses it in memory only, because no compatibility error exists to refuse or write. No rewind happens, because no changed fork sits below the head.
- `ignore-mismatch`: run with the bundled config but leave the stored blob untouched, so the drift is reported again on the next start. This also covers the genesis-only repair at head 0: startup adopts the bundled config in memory but does not persist it.

`update-config-only` and `rewind-and-update` are per-upgrade operator decisions, not permanent settings. If either stays in `config.toml` or in the service flags, every later release whose bundled config differs above the head is adopted automatically at startup, with only a `WARN Adopted bundled built-in chain config` and without backing up the previous stored blob. The same path also replaces an unmarked same-hash custom config that still differs from the bundled one after backfill when no genesis is supplied. Keep the policy out of the permanent configuration, and back up the data directory before starting with it.

`--allow-builtin-config-override` does not apply here: it keeps a same-hash custom config, it does not adopt an updated bundled one. The policy only releases the stored-versus-bundled conflict; a supplied `genesis.json` that itself differs from the bundled config remains a hard conflict. Adoption always uses the bundled config of the running binary, so never combine it with a binary that trails the network's activated schedule.

Behavior change relative to older startup logic:

- The previous behavior was equivalent to `rewind-and-update` and ran unconditionally on writable startup. The default is now `exit`, so an incompatible config makes the node stop and hand the decision to the operator instead of silently rewinding the chain and rewriting stored config.
- To preserve the old automatic-rewind behavior, start with `--chain-config-mismatch-policy=rewind-and-update`.

Operational guidance:

- Prefer `exit` (the default) and investigate why the resolved config disagrees with the stored config before choosing a recovery mode. A mismatch usually means the wrong `--networkid`/`--datadir`/`genesis.json` combination, not a routine upgrade.
- Use `rewind-and-update` only when you intend to roll the head back to the fork boundary and reprocess blocks under the new rules. This is the only policy that keeps the head consistent with the new config.
- `update-config-only` and `ignore-mismatch` are advanced escape hatches and **high-risk options**. They do **not** reprocess blocks that were already imported past the changed fork boundary, so the running head can diverge in state/consensus from a node that rewound. `update-config-only` additionally marks the mismatch as resolved on disk, so the warning will not recur even though no reprocessing happened. Treat both as `may cause state/consensus divergence; expert use only` and use them only when you fully understand the consensus implications.
- `rewind-and-update` and `update-config-only` require a writable open when a `ConfigCompatError` exists (a changed fork sits at or below the head). In readonly mode they then refuse to start so the database is never mutated; reopen in writable mode, or use `exit`/`ignore-mismatch`, to proceed without writes. Built-in drift whose changed forks all sit above the head produces no `ConfigCompatError`: readonly startup adopts the bundled config in memory and leaves the stored blob untouched, so it does not repair the metadata.

## XDPoS Schedule Rule (`1 <= Gap < Epoch`)

`params.XDPoSConfig.CheckSchedule` is part of `ChainConfig.CheckConfigForkOrder` (`params/config.go:792`), so every caller of `CheckConfigForkOrder` judges the XDPoS schedule before a chain or an engine is built.

### What is refused

A chain config that declares an `XDPoS` section must satisfy `1 <= Gap < Epoch`. These shapes are refused, each with the message of the tier it falls in (`Gap == 0` and `Gap > Epoch` share one):

- `Gap == 0`: no gap block exists, so the refresh before the epoch switch never runs.
- `Gap == Epoch`: the gap trigger lands on the epoch switch block, which would have to consume the candidate set the gap block samples.
- `Gap > Epoch`: the checkpoint-minus-`Gap` lookup of the v1 engine addresses heights core's gap predicates never report.
- `Epoch == 0` and `Epoch == 1`: no `gap` satisfies `1 <= gap < epoch`.
- `Gap` or `Epoch` left out entirely, which reads as `0`.

Two gates enforce it:

1. Core's gate, `checkXDPoSSchedule` (`core/xdpos_schedule.go`), sits where a config enters the chain: `Genesis.commit` (`core/genesis.go:857`), the genesis and config resolvers (`core/genesis_load.go:220` in the resolver's defer, `core/genesis_setup.go:79`, `:272`) and `newBlockChain` (`core/blockchain.go:460`).
2. The `params` gate inside `CheckConfigForkOrder` reaches every caller of that function, including `XDPoS.New`/`XDPoS.NewFaker` (`consensus/XDPoS/XDPoS.go:89`, `:135`) and the config backfill and hint validators.

Core's earlier gate is kept because it sees a config before `XDPoS.New` rewrites a missing epoch to `900`. The schedule is judged before the `SwitchBlock % Epoch` alignment, so a config that is both out of bound and misaligned reports the schedule; the alignment check then divides by an epoch the bound has proven to be at least 2.

### Omitted `epoch` is now refused

`XDPoS.New` still repairs `Epoch == 0` to `900` (`consensus/XDPoS/XDPoS.go:86-88`), but only on its own path and only after the config has been judged elsewhere. Paths that previously ran with `epoch` omitted now refuse through their `CheckConfigForkOrder` call:

- `core/genesis_load.go:32`, `:76`, `:81`, `:118`, `:141`, `:308`
- `core/genesis_setup.go:73`, `:266`

A custom network whose genesis declares `XDPoS` but omits `epoch`/`gap` therefore no longer starts with a defaulted epoch; declare both explicitly. The refusal covers a genesis whose hash does not match a bundled network: a built-in hash keeps hydrating its sparse genesis from the bundled config, `epoch` and `gap` included.

### Why `--chain-config-mismatch-policy` does not cover it

The policy reacts to a `ConfigCompatError`, and the resolvers deliberately do not report one for a rejected schedule: the defer in `core/genesis_load.go:215` replaces the error with the schedule refusal and clears `compatErr`, because a config the chain never accepts must not be reported as a rewind target. With an uncorrected config there is no compatibility error for the policy to act on, so no policy value can rescue it.

### Recovery

Correct the schedule first, then pick the path that matches the data directory:

- Data directory that has imported no blocks: re-run `XDC init --datadir <dir> <genesis.json>` with the corrected genesis, which writes the corrected config.
- Data directory that has imported blocks: the corrected schedule is a historical change, so `XDC init` fails with the `ConfigCompatError` and writes nothing. Start the node once in writable mode with the corrected config and `--chain-config-mismatch-policy=update-config-only`, which persists it without moving the head.
- If the correction has to change history rather than relabel it, resynchronise the directory from the corrected genesis.

`update-config-only` does not reprocess already-imported blocks; the consensus risk is described in the policy section above.

## XDPoS v2 Exponential Timeout Lower Bounds

`params.validateV2ExpTimeoutConfig` runs inside `ChainConfig.CheckConfigForkOrder`, so the bounds are judged on every path that admits a chain config: genesis load, stored-config load and the puppeth wizard. `common/countdown.checkExpParams` enforces the same bounds where the duration and the multiplier are computed.

### What is refused

- `timeoutPeriod <= 0`: the engine converts the period with `time.Duration(TimeoutPeriod) * time.Second`, and a non-positive duration makes `time.NewTimer` fire immediately; `startTimer` then re-arms with the same value after every timeout message.
- `expTimeoutConfig.base < 1` while `expTimeoutConfig.maxExponent > 0`: the multiplier is `int64(math.Pow(base, exp))`, so a base below one truncates it to zero once an exponent can occur. At `maxExponent == 0` the exponent is always zero and `math.Pow(base, 0)` is 1 for every base, so `base` is not judged there. `base == 1` is legal.

### Who is affected

- Built-in networks (matched by genesis hash) and the Localnet chain ID (`5151`) backfill omitted `timeoutPeriod` / `expTimeoutConfig` from their bundled configs, so sparse legacy genesis files keep starting.
- Custom/private networks receive only the narrow compatibility backfill (`BackfillCustomMigratedFieldsFrom`), which does not cover the v2 timeout fields. A custom genesis that omits `timeoutPeriod` (decoded as `0`) is refused; one that omits `expTimeoutConfig` is not, because its zero value sits below the exponent gate above.
- `allConfigs` rounds that a built-in/Localnet backfill source does not contain are not backfilled either; the same split applies to them.

### Why `--chain-config-mismatch-policy` does not cover it

The policy reacts to a `ConfigCompatError`; a config rejected by `CheckConfigForkOrder` never produces one, so no policy value can start it.

### Recovery

- A genesis that only omits `expTimeoutConfig` needs no recovery: it starts as is.
- A genesis whose `timeoutPeriod` is not positive must declare one. The genesis hash does not change, and a period correction is not a historical schedule change (`v2ConsensusConfigEqual` does not compare the timeout fields), so re-running `XDC init --datadir <dir> <genesis.json>` with the corrected genesis rewrites the stored config without a rewind. If a `ConfigCompatError` is reported for other reasons, follow the mismatch-policy section above; resynchronise when the correction has to change history.

## XDPoS Fast Sync Requires a Pinned Pivot

Fast sync does not execute the blocks below its pivot and does not fully verify their headers. It does not build gap snapshots by executing those blocks, so while their headers are imported there is no snapshot to check a v2 epoch-switch validator list against; a pinned sync derives the gap snapshots afterwards from the downloaded gap-block state, once the pivot hash has matched. The reduced v1 check does not compare checkpoint signer lists either. Every validator list used to verify the blocks after the pivot, including the list the first v2 epoch starts from, descends from those headers, so a pivot below the v2 switch block is no safer than one above it. Below the pivot, the only thing that authenticates those lists is a pivot hash the operator pins: every canonical ancestor of that pivot is bound to it through the parent-hash chain.

### What changes

- On an XDPoS chain, a fast sync with a pivot above the genesis is refused unless `--fastsyncpivotnumber`, `--fastsyncpivothash` and `--fastsyncpivotroot` are all set, wherever the pivot lies relative to the v2 switch block. The node logs `XDPoS fast sync needs a pinned pivot, falling back to full sync` and continues with a full sync, which executes every block and needs no pivot. The node refuses before it knows the peer's height, so this also happens when the peer's head is at block 64 or below and fast sync would have picked no pivot. Every block is then imported in full either way.
- The refusal happens before anything is downloaded.
- When the block head is still the genesis and headers or snap-synced blocks are stored above it, for example from a fast sync that was interrupted or that ran on an earlier binary, the refusal drops them (`SetHead(0)`) before the full sync starts. The node decides this when it picks the sync mode, before it compares that stored data with any peer, so a stored branch heavier than every peer, or one forked deeper than the ancestor search reaches, cannot hold the node in place. This also applies after a restart with `--syncmode full`, and the node logs `Not resuming an unpinned XDPoS fast sync, using full sync`.
- A fast sync that resumes with the pinned pivot already stored, at or below the common ancestor, compares the stored block's hash with `--fastsyncpivothash` before it continues, and records it as the pinned pivot. A mismatch, for example after the pin was changed between runs, is refused with `pivot block hash mismatch`. A pivot below the one already recorded leaves the record in place.
- The pinned pivot is recorded in the database. An epoch switch at or below it on the canonical chain keeps the validator list in its header when its gap snapshot is missing. A side-chain header at the same height does not: it is refused at verification and before any re-execution that skips the seal check. Such a re-execution also refuses an epoch switch whose own gap block is not the canonical one: its branch diverges at or below the gap height, including a fork of the gap block itself, and the node has no snapshot for that gap block. A branch that diverges above the gap block shares the canonical snapshot and is checked against it.

### Who is affected

- Nodes started with `--syncmode fast` (`SYNC_MODE=fast` in the start scripts) without the three pivot values. They now run a full sync, which takes longer. The start scripts default to `full`.
- Nodes that completed a fast sync with an earlier binary have no pinned pivot recorded. If such a node has to re-execute pruned blocks across an epoch switch whose gap snapshot it lacks, for example to reorganise onto a side chain, that re-execution is refused. Resynchronise it with a pinned pivot or with a full sync.

### How to fast sync

Read the pivot's number, hash and state root from a node you trust, for example with `eth_getBlockByNumber` on your own synced node, and start an empty data directory with all three flags. A pivot whose hash differs from `--fastsyncpivothash` is refused with `pivot block hash mismatch`, and the peer that served it is backed off. The node also logs `Fast sync pivot does not match the pinned hash`. If that repeats with every peer, the pin itself is wrong or the data directory holds another branch: check the three values, or resync with an empty data directory.

## Startup API Semantics

The startup helpers now have distinct writable vs. readonly roles:

| Helper                      | Intended use                                               | Side effects                                                                              | Return shape                                                           | Operational meaning                                                                                                                                                |
| --------------------------- | ---------------------------------------------------------- | ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `SetupGenesisBlock`         | Writable startup and repair                                | May write the resolved `ChainConfig` and may persist the same-hash custom override marker | `(*params.ChainConfig, common.Hash, *params.ConfigCompatError, error)` | `compatErr` means the caller must decide whether to rewind/repair before continuing. The helper does not perform the rewind itself.                                |
| `LoadChainConfigWithCompat` | Readonly startup checks                                    | No database writes                                                                        | `(*params.ChainConfig, common.Hash, *params.ConfigCompatError, error)` | Mirrors writable normalization rules, but only reports what writable startup would need to repair or rewind.                                                       |
| `LoadChainConfig`           | Legacy readonly callers that only need the resolved config | No database writes                                                                        | `(*params.ChainConfig, common.Hash, error)`                            | Compatibility rewind metadata is intentionally discarded. Callers that need to distinguish hard failure from required repair must use `LoadChainConfigWithCompat`. |

`SetupGenesisBlockWithPolicy` and `LoadChainConfigWithCompatWithPolicy` are the policy-aware variants used by node startup and by the mismatch-policy paths below; the helpers in the table above keep the default `exit` policy.

Important behavior changes relative to older startup logic:

- `SetupGenesisBlock` no longer relies on a broad `params.AllEthashProtocolChanges` fallback for ambiguous stored metadata. Classification now follows the network classes and same-hash override rules described in this document.
- `SetupGenesisBlock` and `LoadChainConfigWithCompat` preserve `ConfigCompatError` values even when `compatErr.RewindTo == 0`. A rewind-to-zero compatibility error still means the stored chain metadata and the requested config disagree in a way the caller must handle explicitly.
- Because both helpers now return `compatErr` separately from `error`, callers should treat `compatErr != nil` as a required operator decision, not as a successful startup.

## Schema Change: `chainConfigOverride`

Same-hash custom chains now persist a dedicated metadata marker under the rawdb key prefix:

```text
xdc-cfg-override-<genesisHash>
```

The value is a versioned payload written by `WriteChainConfigOverride` when a data directory is intentionally using a custom `ChainConfig` for a genesis hash that also matches a bundled built-in network. The current format is two bytes:

```text
{version=1, flags=1}
```

This change does not bump `core.BlockChainVersion`. The marker is additive metadata under a new rawdb key prefix; it does not rewrite existing block, receipt, trie, or chain-config encodings, and it does not change the meaning of `databaseVersionKey`. Older binaries that do not know this key simply leave it unread.

The override prefix intentionally no longer shares the `ethereum-config-` prefix namespace, so future rawdb prefix iteration over chain-config blobs does not accidentally scan override metadata.

This marker is used to distinguish:

- an ordinary built-in chain using the bundled config for chain IDs `50`, `51`, or `551`
- a custom chain that intentionally reuses the same genesis block contents/hash

Forward-compatibility rules:

- New binaries treat a missing marker as "not explicitly override-backed".
- Writable startup can still recognize some legacy pre-marker same-hash custom chains from the stored config and then persist the marker as a one-way metadata repair.
- Once the versioned marker has been written, the data directory should be considered migrated to the new schema.

Downgrade warning:

- Older binaries do not know about the versioned `chainConfigOverride` metadata.
- At the rawdb layer they ignore the additional key, but because they never consult the marker they cannot preserve the upgraded same-hash custom-chain classification rules.
- If you start a new binary and allow it to persist the new marker, then roll back to an older binary on the same data directory, the old binary may misclassify the chain instead of refusing startup.
- For a same-hash custom chain, that downgrade can surface `errGenesisConfigConflict` or cause the node to ignore the intended custom classification because the old code cannot see the override marker.

Operational guidance:

- Do not downgrade an override-backed same-hash custom chain to an older binary after the marker has been written unless you also restore a pre-migration data-directory backup.
- If you must test an older binary, use a snapshot taken before the marker existed, not the already-migrated live database.

## Compatibility Matrix For Existing Mainnet/Testnet/Devnet Databases

This matrix applies to data directories whose canonical genesis hash is one of the bundled built-in networks:

- Mainnet (`ChainID == 50`)
- Testnet (`ChainID == 51`)
- Devnet (`ChainID == 551`)

Use the matching runtime flag on the upgraded binary:

- Mainnet: `XDC --mainnet ...`
- Testnet: `XDC --testnet ...`
- Devnet: `XDC --devnet ...`

Ordinary built-in Mainnet, Testnet, or Devnet database using the bundled config

  - First startup on the current binary: Supported as a direct restart with the matching built-in runtime flag. No explicit `genesis.json` is required for ordinary built-in data directories.
  - State after successful upgrade or repair: Remains a built-in network database. Ordinary startup does not need to persist `chainConfigOverride` metadata for this path.
  - Can the same post-upgrade database be reopened by an older binary? Usually yes. The additive override-marker schema is not required for an ordinary built-in database, so rollback risk is much lower. Still take a backup before any downgrade.
  - Operator guidance: A normal rolling upgrade is acceptable. Keep the network selection explicit with `--mainnet`, `--testnet`, or `--devnet`.

Ordinary built-in database whose stored config is a previous bundled schedule (same genesis hash and chain ID)

  - First startup on the current binary: Stops with `errGenesisConfigConflict` under the default `exit` policy when every changed fork is still above the head and the head is above block 0, because no `ConfigCompatError` exists to rewind. Start with `--chain-config-mismatch-policy=update-config-only` (or `rewind-and-update`) to adopt the bundled config and persist it, or back up the data directory and delete the chain-config blob for that genesis hash (rawdb key `ethereum-config-` followed by the 32 raw hash bytes, not the hex text) so `repair_missing_chain_config` rebuilds it from the bundled genesis. `XDC init` against an existing data directory whose head is above block 0 hits the same conflict under the default policy; against a genesis-only data directory (head block 0) it repairs and persists the bundled config instead.
  - State after successful upgrade or repair: The stored config equals the bundled one again. No `chainConfigOverride` marker is written, no block is rewound, and the head does not move.
  - Can the same post-upgrade database be reopened by an older binary? No, not safely. The older binary bundles the previous schedule again, sees the same stored-versus-bundled drift, and refuses to start (or, under a mismatch policy, would adopt its own older schedule). Keep the upgraded binary or restore a pre-upgrade backup.
  - Operator guidance: Prefer `update-config-only` on a synced node, but only after confirming that every changed fork sits above the head. When a changed fork is at or below the head, setup returns a `ConfigCompatError` first and `update-config-only` persists the config without rewinding, leaving already-imported blocks under the old rules. `ignore-mismatch` also starts but leaves the stored blob stale. Reserve a fresh data directory for cases where no policy path is available.

Legacy pre-marker same-hash custom database on a built-in genesis hash or chain ID, with no persisted override marker yet

  - First startup on the current binary: Not safe as a plain restart. Readonly checks and restart attempts without the authoritative custom `genesis.json` can fail with `errGenesisConfigConflict`. The current binary does not implicitly migrate this case on a readonly path.
  - State after successful upgrade or repair: After a writable repair, typically `XDC --allow-builtin-config-override init --datadir <datadir> /path/to/genesis.json` or another writable startup with the matching authoritative genesis, the node persists the repaired chain-config metadata and the `chainConfigOverride` marker. Later readonly reopen paths on the current binary can then use the stored custom classification directly; writable restarts that would repair or rewrite metadata still require `--allow-builtin-config-override`.
  - Can the same post-upgrade database be reopened by an older binary? No, not safely after the repair has written the marker. Older binaries ignore the marker and may misclassify the chain or surface a config conflict.
  - Operator guidance: Treat the first upgraded start as a migration. Back up the data directory, run the writable repair with the exact matching custom genesis and `--allow-builtin-config-override`, then use readonly commands normally once that migration has completed. Keep `--allow-builtin-config-override` on later writable repair or rewrite paths that must continue to honor the stored custom override instead of the bundled built-in config.

Already-migrated same-hash custom database on a built-in genesis hash or chain ID, with `chainConfigOverride` already present

  - First startup on the current binary: Supported on the current binary. The marker preserves same-hash custom classification for that data directory, so readonly reopen paths use the stored custom config directly. Writable startup paths that may rewrite metadata still require `--allow-builtin-config-override`.
  - State after successful upgrade or repair: Remains an override-backed same-hash custom database. Current binaries continue to honor the stored custom classification and repaired metadata.
  - Can the same post-upgrade database be reopened by an older binary? No, not safely. This is the downgrade case called out above: older binaries do not understand `chainConfigOverride` and cannot preserve the upgraded classification rules.
  - Operator guidance: Do not downgrade on the same live database. If an older binary must be tested, restore a backup or snapshot taken before the marker existed.

Operational summary:

- For ordinary built-in Mainnet, Testnet, and Devnet databases, upgrade is a direct binary replacement plus the matching runtime flag, provided the bundled fork schedule did not change between the two binaries. When it did, the stored built-in config differs from the bundled one: the default `exit` mismatch policy stops at startup; see the chain-config mismatch policy section above.
- For same-hash custom databases that reuse a built-in identity surface, compatibility depends on whether the directory has already been migrated to the explicit override-marker schema.
- The one-way compatibility boundary is the first successful writable migration that persists `chainConfigOverride`.

## Operator Impact and Repair Workflow

Readonly checks can now tell you that the database is logically repairable but not safe to continue with as-is.

Typical cases:

- `LoadChainConfigWithCompat` returns a non-nil `compatErr`
- a same-hash custom chain is missing its stored config blob and must be reopened with an explicit genesis on a writable path
- writable startup needs to persist the new override marker for a legacy pre-marker same-hash custom chain

In those cases, the correct response is to reopen the data directory in a writable mode using the current binary and repair the metadata, rather than to keep retrying readonly startup.

For a legacy pre-marker same-hash custom database, do not expect an ordinary restart or a readonly command to perform that migration implicitly. The repair must be done on a writable path with the authoritative matching `genesis.json` and explicit `--allow-builtin-config-override`.

Recommended operator workflow:

1. Stop the node and back up the data directory.
2. Run the current binary in a writable startup path. For same-hash custom chains on built-in IDs, include `--allow-builtin-config-override` and the explicit matching `genesis.json`.
3. Allow writable startup or `XDC init` to persist the repaired chain-config metadata and, when applicable, the override marker.
4. Restart and confirm the resolved chain config matches expectations. For same-hash custom chains on built-in IDs, readonly reopen paths can use the stored override-backed classification directly after migration. Continue to include `--allow-builtin-config-override` only on later writable repair or metadata-rewrite commands.

## Minimal Upgrade Checklist For Strict XDC Fork Config Validation

Nodes now reject any chain config that enables XDPoS or any XDC-specific fork field unless the following strict required fields are resolved: fork switches to a block number (`0` means active from genesis) and system-contract addresses to non-zero addresses.

Operator checklist before the first restart on the upgraded binary:

- Confirm which authoritative source you will trust for the repair: the persisted chain-config blob in the data directory, or the external `genesis.json` used for `XDC init` or writable repair. The field names below are Go names; the `genesis.json` keys are the JSON names shown in the example further down.
- Confirm that source explicitly declares every required field below.

Top-level XDC fork and system-contract fields:

- [ ] `TIPTRC21FeeBlock`
- [ ] `Gas50xBlock`
- [ ] `TRC21IssuerSMC`
- [ ] `XDCXListingSMC`
- [ ] `RelayerRegistrationSMC`
- [ ] `LendingRegistrationSMC`

XDPoS root fields:

- [ ] `XDPoS`
- [ ] `XDPoS.FoundationWalletAddr`
- [ ] `XDPoS.MaxMasternodesV2`
- [ ] `XDPoS.V2`

XDPoS v2 fields:

- [ ] `XDPoS.V2.SwitchBlock`
- [ ] `XDPoS.V2.CurrentConfig`
- [ ] `XDPoS.V2.AllConfigs`
- [ ] `XDPoS.V2.AllConfigs[0]`

Recommended operator check while filling the list:

- Treat every blank, omitted key, `null`, `0`, or zero-address value as a stop signal until you have confirmed that the current validation path really allows it.
- If startup is expected to run with XDPoS enabled, verify that the authoritative source contains the full `XDPoS` object, not only selected nested fields.

For custom or private networks, do not rely on omission as an upgrade strategy. If the persisted config is incomplete, update the `config` section in the authoritative `genesis.json` so the writable repair path can persist the full strict-validation field set.

For legacy custom XDPoS networks, older sparse genesis files can still pass startup migration when those keys were omitted entirely. In that case `hydrateLegacyCompatibleCustomChainConfig` backfills the historical migrated fields from `params.LocalnetChainConfig` before strict validation runs.

Important caveat:

- Auto-hydration only applies to omitted fields.
- Explicit `0`, `null`, or zero-address values remain authoritative and will still fail strict validation if the field is required.
- The narrow custom-network backfill only runs when the config already has an `XDPoS` section. If `config.XDPoS` is missing entirely, writable startup cannot synthesize the missing nested XDPoS fields for you; the authoritative `genesis.json` must declare them explicitly.

Minimal `genesis.json` example for a custom XDPoS chain:

- Use this as a shape reference for the strict-validation fields, not as a production template.
- Replace the addresses, `chainId`, fork heights, and reward values with the authoritative values for your network.
- The fork block values shown as `0` only demonstrate that the field must be declared. They are not universally valid defaults for an existing private chain. Also declare `pragueBlock`, `osakaBlock` and `amsterdamBlock` explicitly (`null` unless you schedule them), as the fork declaration requirement above asks.
- If the chain is already initialized, merge these `config` fields into your existing `genesis.json`; do not change other genesis fields unless you intentionally want a different genesis hash.

```json
{
  "config": {
    "chainId": 1337,
    "homesteadBlock": 0,
    "eip150Block": 0,
    "eip155Block": 0,
    "eip158Block": 0,
    "byzantiumBlock": 0,
    "constantinopleBlock": 0,
    "petersburgBlock": 0,
    "istanbulBlock": 0,
    "tip2019Block": 0,
    "tipSigningBlock": 0,
    "tipRandomizeBlock": 0,
    "tipIncreaseMasternodesBlock": 0,
    "tipNoHalvingMNRewardBlock": 0,
    "tipXDCXBlock": 0,
    "tipXDCXLendingBlock": 0,
    "tipXDCXCancellationFeeBlock": 0,
    "tipTRC21FeeBlock": 0,
    "gas50xBlock": 0,
    "trc21IssuerSMC": "0x0000000000000000000000000000000000000101",
    "xdcxListingSMC": "0x0000000000000000000000000000000000000102",
    "relayerRegistrationSMC": "0x0000000000000000000000000000000000000103",
    "lendingRegistrationSMC": "0x0000000000000000000000000000000000000104",
    "XDPoS": {
      "period": 2,
      "epoch": 900,
      "reward": 5000,
      "rewardCheckpoint": 900,
      "gap": 450,
      "foundationWalletAddr": "0x0000000000000000000000000000000000000068",
      "maxMasternodesV2": 108,
      "v2": {
        "switchEpoch": 1,
        "switchBlock": 900,
        "config": {
          "maxMasternodes": 108,
          "switchRound": 0,
          "minePeriod": 2,
          "timeoutSyncThreshold": 3,
          "timeoutPeriod": 10,
          "certificateThreshold": 0.667,
          "expTimeoutConfig": {
            "base": 1,
            "maxExponent": 0
          }
        },
        "allConfigs": {
          "0": {
            "maxMasternodes": 108,
            "switchRound": 0,
            "minePeriod": 2,
            "timeoutSyncThreshold": 3,
            "timeoutPeriod": 10,
            "certificateThreshold": 0.667,
            "expTimeoutConfig": {
              "base": 1,
              "maxExponent": 0
            }
          }
        }
      }
    }
  },
  "alloc": {},
  "coinbase": "0x0000000000000000000000000000000000000000",
  "difficulty": "0x20000",
  "extraData": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
  "gasLimit": "0x2fefd8",
  "mixhash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "nonce": "0x0000000000000042",
  "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "timestamp": "0x00"
}
```

If the first upgraded startup fails with `missing fork switch` for one of the fields above, treat it as a migration task rather than a transient startup error. Reopen the data directory through a writable path and ensure the persisted config or external `genesis.json` carries the required values.

Do not treat a readonly compatibility warning as a harmless cosmetic diff. It means the writable path would need to repair metadata or require an explicit rewind decision before startup should proceed. The recovery mode for that rewind decision is selected with `--chain-config-mismatch-policy` (see [Chain Config Mismatch Policy](#chain-config-mismatch-policy---chain-config-mismatch-policy)).

## Same-Hash Custom Chains on Built-In IDs (`50` / `51` / `551`)

The most error-prone migration path is a custom genesis that intentionally reuses the same block contents and built-in identity surface as:

- Mainnet (`ChainID == 50`)
- Testnet (`ChainID == 51`)
- Devnet (`ChainID == 551`)

For these chains, classification now depends on more than the genesis hash alone.

Practical rules:

1. If the data directory already carries the override marker, the chain is treated as a same-hash custom chain for that directory.
2. If the marker is absent, writable startup may still recognize a legacy stored custom config and migrate the directory by writing the marker.
3. If both the marker and the custom stored config are missing, the node falls back to bundled built-in classification for that hash.

Migration guidance for operators:

1. Keep the exact custom `genesis.json` used to initialize the chain. You need it for repair and restart if the stored chain-config metadata is missing.
2. Run a writable startup with the current binary and `--allow-builtin-config-override` at least once so legacy pre-marker databases can be migrated and the override marker can be persisted.
3. After migration, avoid downgrading to older binaries on the same database.
4. If readonly startup reports a conflict on a chain that should be same-hash custom, treat that as missing or incomplete stored override metadata: either start from a fresh datadir by deleting `chaindata` and reinitializing with the intended genesis, or repair the existing directory with a writable startup using `--allow-builtin-config-override` and the matching explicit genesis.

For same-hash custom chains on built-in IDs, `--allow-builtin-config-override` is an explicit operator acknowledgement for writable repair and metadata-rewrite paths. Without it, the current binary rejects attempts to create, repair, or rewrite the override instead of silently treating a matching built-in hash as custom. When the override is accepted, startup logs `YOU ARE OVERRIDING BUILTIN CHAIN CONFIG`. If stored override metadata is already authoritative and the operator also supplies a matching `genesis.json`, startup additionally logs `ignored caller-provided genesis because stored override is authoritative` to make it explicit that the stored override won and the provided file was not used. Readonly reopen paths can use the persisted marker and stored config without repeating the flag.

Minimal repair sequence for a legacy pre-marker same-hash custom database:

1. Back up the data directory.
2. Choose the repair path: either start from a fresh datadir by deleting `chaindata` and reinitialize with the intended genesis, or run `XDC --allow-builtin-config-override --datadir <datadir> init /path/to/genesis.json` or another writable startup path with `--allow-builtin-config-override` and the same authoritative genesis file.
3. Let the current binary persist the repaired chain-config metadata and override marker.
4. After that writable migration completes, readonly commands can reopen the database normally. Use `--allow-builtin-config-override` again only for later writable repair or rewrite paths.

The helper logic behind `isLegacyStoredCustomBuiltInConfig` and `shouldAllowCustomBuiltInConfig` is intentionally conservative. Its purpose is to preserve legitimate legacy custom deployments, not to guess operator intent from incomplete metadata. When in doubt, prefer an explicit writable repair with the authoritative custom genesis file.

## Upgrading ChainConfig

Use this procedure when the chain is already running and you want to add a new future fork or otherwise change `ChainConfig` without changing the canonical genesis block.

### Prerequisites

- Back up the data directory and record the current head block number.
- Start from the current effective custom or built-in config, not from an old template.
- Keep the genesis block contents unchanged. Do not modify alloc, nonce, timestamp, extra data, gas limit, difficulty, or any other field that would change the genesis hash.
- Change only future-compatible values in the `config` section.
- For same-hash custom chains, the data directory must already be an override-backed same-hash custom chain. Otherwise the node still treats that hash as a bundled network.

### Steps

- Update the `config` section in your `genesis.json` with the new future fork switch or other future-only config value.
- Make sure all required migrated fields, system-contract addresses, and XDPoS settings remain explicitly declared, including `XDPoS.FoundationWalletAddr`, `XDPoS.MaxMasternodesV2`, `XDPoS.V2.SwitchBlock`, `XDPoS.V2.CurrentConfig`, and `XDPoS.V2.AllConfigs`.
- Verify that each new or modified fork switch is still in the future and that fork ordering remains valid.
- Apply the update with:

  ```bash
  XDC --datadir <datadir> init /path/to/genesis.json
  ```

  For same-hash custom chains on built-in IDs, use:

  ```bash
  XDC --allow-builtin-config-override --datadir <datadir> init /path/to/genesis.json
  ```

- Restart the node normally. For same-hash custom chains on built-in IDs, readonly reopen paths can restart normally once the override marker is already persisted. Use `--allow-builtin-config-override` only if this restart is a writable repair or metadata-rewrite path.
- Verify that the node is now using the expected updated chain config.

### Important Notes

- Running `XDC init` on a non-empty data directory does not recreate the canonical genesis block when the genesis hash is unchanged. It re-runs startup chain-config validation with the explicit genesis/config you provide.
- If the proposed config change would alter the genesis hash, treat it as a different chain and use a fresh data directory instead of trying to mutate the existing one in place.
- If a new fork point is no longer entirely in the future, compatibility checks may return a `ConfigCompatError` and require a rewind or another migration workflow instead of an in-place update.

## Devnet Fork Schedule

The built-in devnet entry in `genesis/devnet.json` and `params/config_networks.go` schedules the base-fee burn at `1782900`. Upgrade every devnet node before that block, because an unupgraded node credits the base fee to the owner and rejects blocks produced by upgraded nodes.

A devnet node built before this schedule hydrates the missing `tipBaseFeeBurnBlock` from the bundled config at startup. That first start must happen before `1782900`: the hydrated value is used in memory and an ordinary restart does not rewrite the stored chain config, so a first start after `1782900` reports no compatibility error and no warning, even though the imported history was validated without the burn. Such a node burns from its next block on a chain that differs from peers that upgraded in time, and it forks off. Recover by rewinding to `1782899` or by resyncing from a snapshot taken before `1782900`. Back up the data directory before rewinding: when the block or its state for `1782899` is no longer available, the rewind falls back to genesis without returning an error. After the rewind, check that `eth.blockNumber` reports `1782899`; if it does not, or the required state is unavailable, resync from a snapshot taken before `1782900` instead. Startup only rejects that state when the stored config carries an explicit `"tipBaseFeeBurnBlock": null`, which surfaces a compatibility error at `rewindto 1782899`; an omitted key is hydrated silently.

The same entry schedules the strict validator order at `2178900`, the first multiple of the 900-block epoch at least 48 hours of 2-second blocks past `2091828`. Upgrade every devnet node before that block: an unupgraded node keeps the set comparison, so it accepts an epoch-switch header whose validator list is a permutation of the derived one, which upgraded nodes reject. The new height also enters `GatherForks` only on the upgraded binary, so once an upgraded node's head reaches `2178900`, it and an unupgraded node reject each other's new eth handshakes, whether or not such a header ever appears. While the upgraded node is below `2178900`, both sides announce the same checksum and connect, even when the unupgraded node is already past that height. The fork filter runs only during the handshake: peers connected before activation stay connected, and `xdc/100` sessions carry no fork ID, so they are not filtered at all. A connected peer is therefore no evidence that it runs the upgraded binary; check each node's version instead. Honest proposers already write the derived order, so header validation agrees for as long as no permuted header appears.

A devnet node built before this schedule hydrates the missing `tipValidatorOrderBlock` from the bundled config at startup, the same way it does `tipBaseFeeBurnBlock`. A first start after `2178900` reports no compatibility error, and the node enforces the order only from its next block. Unlike the burn, this changes no state: such a node stays on the same chain unless an epoch-switch header at or after `2178900` carried a permuted list. If one did, recover the same way as for the burn. Back up the data directory, then rewind to `2178899`. When the block or its state for `2178899` is no longer available, the rewind falls back to genesis without returning an error, and `debug_setHead` replies with success whatever the rewind did, so a successful reply does not show the rewind completed. After the rewind, check that `eth.blockNumber` reports `2178899`; if it does not, or the required state is unavailable, resync from a snapshot taken before `2178900` instead.

The same entry rotates the foundation wallet at `2178900`, the first multiple of the 900-block epoch at least 48 hours of 2-second blocks past `2091828`: from that block on, the foundation share of the epoch reward goes to `XDPoS.newFoundationWalletAddr` (`0x49c313eA1213F443467C6206255f6F3f1C86F126`) instead of `XDPoS.foundationWalletAddr` (`0xf8b10955abe83acfdae2dbd4b5d351fc5e1c3672`). Upgrade every devnet node before that block. An unupgraded node keeps paying the old address, so from the first paying checkpoint at or after `2178900` (`2178900` itself) its state root differs from upgraded nodes and it rejects their blocks.

A devnet node built before this schedule hydrates the missing `tipFoundationWalletBlock` and `newFoundationWalletAddr` from the bundled config at startup, the same way it does `tipBaseFeeBurnBlock`, and that first start must also happen before `2178900`. A first start after `2178900` reports no compatibility error, but the history the node already holds paid the old address at `2178900`, so it stays off the chain its upgraded peers follow. Recover the same way as for the burn: back up the data directory, rewind to `2178899` and check that `eth.blockNumber` reports `2178899`, or resync from a snapshot taken before `2178900`.

## Testnet Fork Schedule

The built-in testnet entry in `genesis/testnet.json` and `params/config_networks.go` carries the schedule the live Apothem network runs:

- Prague: `84333000`, not the `87633000` an older binary schedules. The network activated it, including the Multicall3 preinstall that writes state at the activation block.
- TIPProportionalReward: `84733000`, around 2026-10-30 at the observed block time.
- TIPBaseFeeBurn: `87065000`, around 2026-12-25 10:00 AEDT at the observed block time. Upgrade every testnet node before that block: an unupgraded node credits the base fee to the owner and rejects blocks produced by upgraded nodes. A node built before this schedule hydrates the missing `tipBaseFeeBurnBlock` at startup only in memory, so its first start on this build must happen before `87065000`; otherwise rewind to `87064999` or resync from an earlier snapshot, as described for devnet above.

Prague is already behind the head the network had reached on 2026-10-27 (`84606378`), and TIPProportionalReward followed around 2026-10-30 at the observed block time, so a testnet node built from a binary that predates this schedule stops at startup: its stored chain config differs from the bundled one and the default `exit` mismatch policy refuses to start; see the chain-config mismatch policy section above. A node that already runs the schedule is unaffected and keeps restarting on its existing data directory.

## Reward Forks: TIPFixedReward and TIPProportionalReward

- `tipUpgradeRewardBlock` is renamed to `tipFixedRewardBlock`. The legacy key is still accepted when a genesis file or a stored chain config is read, so testnet keeps its activation at `83600000` with no migration. A config that carries both keys with different values is rejected.
- Downgrade warning: once this binary writes the chain config back, it is stored under `tipFixedRewardBlock`. Older binaries do not know that key and see the fixed-reward fork as unset, so they compute different rewards. Do not downgrade a node on the same data directory after it has run this binary; restore a backup taken before the upgrade instead.
- `tipProportionalRewardBlock` pays each masternode, protector and observer `perNodeReward × min(sign, signSlots) / signSlots`; the unearned share is not minted. It does not depend on `tipFixedRewardBlock`, and when both are active it takes precedence.
- Activation boundary: the reward model is chosen at the paying checkpoint, while the rewarded epoch is two epochs earlier. The first checkpoint at or after the activation height therefore pays an epoch that lies entirely before activation under the new model. With devnet's activation at `50000` and an epoch of 900, the first affected checkpoint is `50400`, paying epoch `[48601, 49499]`. TIPFixedReward behaves the same way.
- Devnet: `tipFixedRewardBlock` is unset and `tipProportionalRewardBlock` is `50000`. That changes the rules of a fork that existing devnet databases have already passed, so the built-in devnet direct restart described in the compatibility matrix above does not apply to this change. Opening an existing devnet database fails with `provided genesis config conflicts with built-in chain config`; start devnet nodes from a fresh data directory.
- Testnet: `tipProportionalRewardBlock` is `84733000` (around 2026-10-30). The network has already passed it, so the first paying checkpoint is `84733200` (`94148 × 900`), which pays the epoch before activation under the new model, exactly as the activation-boundary bullet above describes. Nodes that already run this schedule restart on their existing data directory; nodes whose stored chain config predates it stop at startup under the default `exit` policy — see "Testnet Fork Schedule" above.
- Mainnet and localnet leave `tipProportionalRewardBlock` unset.

## Foundation Wallet Rotation: TIPFoundationWallet

- `tipFoundationWalletBlock` moves the foundation share of the epoch reward from `XDPoS.foundationWalletAddr` to `XDPoS.newFoundationWalletAddr`. Checkpoints below the block keep paying the old address, so the chain history replays unchanged. The V1 and V2 reward hooks and `GetVotersRewards` all take the address from `FoundationWalletAddrAt`.
- Activation boundary: the address is chosen at the paying checkpoint, the same way the reward model is chosen in the section above. The first checkpoint at or after the activation height pays the new address, although the epoch it rewards ends before activation.
- Validation: once the block is set, `newFoundationWalletAddr` must be a non-zero address that differs from `foundationWalletAddr`, otherwise startup is refused. The fork sits outside the linear fork order. Its one ordering rule is that it must be scheduled at or after `tipProportionalRewardBlock` when that block is set too; see ADR 0002.
- Schedule: devnet rotates at `2178900` to `0x49c313eA1213F443467C6206255f6F3f1C86F126`; see "Devnet Fork Schedule" above. Mainnet and testnet declare `newFoundationWalletAddr` as `xdce6b314e76Bd22Bd6917690504Fe5B15Ab8356662` but leave `tipFoundationWalletBlock` unset, so their rewards do not change; a later release schedules the block. Localnet leaves both unset.
- Existing mainnet and testnet nodes: a stored chain config that predates the address omits the key, so startup fills it in from the bundled config through the full backfill and the node starts under the default `exit` mismatch policy. With the block unset, the address is never paid. A same-hash custom override inherits the address the same way; it changes nothing until the override also inherits or declares `tipFoundationWalletBlock`.
- Backfill: built-in networks, same-hash custom overrides and localnet receive both fields through the full backfill, so a node whose stored chain config predates them picks up a rotation as soon as a release schedules one. For a same-hash custom override that means the built-in network's new address too: unless the override declares `"tipFoundationWalletBlock": null`, or declares both fields itself, it pays its foundation share to that address from the activation block on. Custom networks under their own genesis hash receive only the narrow backfill, which covers neither field, so they rotate only when their own config declares both.
- Opting out: to decline a rotation that the backfill source schedules, declare `"tipFoundationWalletBlock": null`. Backfill may still fill in `newFoundationWalletAddr`, but with the block off that address is never paid. An explicit zero `newFoundationWalletAddr` is kept as written, also after the node writes the config back, but it does not switch the rotation off. If the block is still inherited, startup is refused because the rotation has no address to pay.
- JSON: `newFoundationWalletAddr` is left out when it is the zero address and the source JSON did not declare it, so configs without the rotation serialize as before. A zero address that the JSON declared is written back.
- Changing the schedule: moving or removing `tipFoundationWalletBlock`, or changing `newFoundationWalletAddr`, is a plain update while the block is still ahead of the head. Once the head has reached the block, either change rewrites rewards that were already paid, and the compatibility check asks for a rewind to the block before activation. Changing `foundationWalletAddr` is rejected as before, with or without the rotation.

## Validator Order: TIPValidatorOrder

- `tipValidatorOrderBlock` makes the validator list in an epoch-switch header match the list the node derives in order, not only in membership. The order is the next epoch's leader schedule, so without this fork the proposer of an epoch switch can publish any permutation of the correct set and choose which validator leads which round. Penalties are still compared as a set: their order follows Go map iteration and differs between nodes.
- Activation: the strict check applies to an epoch-switch header at or above the fork block. Headers below it keep the set comparison they were accepted under, so a full sync replays existing chains unchanged.
- Why it is a fork: the order was never enforced, and masternodes with equal stake are ordered only by the sort algorithm. An ungated check would run on every historical header, and a past header in a different order would stop a full sync at that block. A network can schedule the fork from an early height once a replay of its history under the strict check finds no mismatch; otherwise schedule it ahead of the head.
- Block production does not change: honest proposers already write the derived order.
- Fork order: the fork has no ordering dependency on any other fork. It sits outside the linear order and is accepted at any height; see ADR 0002.
- Schedule: devnet schedules it at `2178900`; see "Devnet Fork Schedule" above. Mainnet, testnet and localnet leave `tipValidatorOrderBlock` unset. Built-in networks and localnet receive it through the full backfill once a release schedules it. A same-hash custom override receives it too: the full backfill is chosen by genesis hash alone, so a private chain that shares a built-in genesis hash inherits the block that the built-in network schedules. To decline it, such a chain declares `"tipValidatorOrderBlock": null`. Custom networks with their own genesis hash get only the narrow backfill, which does not cover the block, so they enforce the order only when their own config declares it.
- Mixed versions: a node on an older binary ignores the key and keeps the set comparison, so it would accept a permuted list that upgraded nodes reject. Upgrade every node before the fork activates. Moving or removing the block once the head has reached it asks for a rewind, like any other fork.
- Fast sync: headers below the pivot are imported without the full check, so the validator lists of their epoch switches are not compared with the derived list on import. Before it commits the pivot, fast sync runs the full check on the epoch switches at or above the fork in a window that starts about two epochs below the pivot's epoch. Their lists are derived from the snapshots of the V2 gap blocks it syncs and from the bootstrap snapshot, which the node builds from the V2 switch header. That window always holds the epoch switch whose list leads the blocks after the pivot, so after the pivot the node follows the leader schedule a full-syncing node derives. A rejected epoch switch ends the sync cycle as an invalid chain: the peer is dropped, the pivot is not committed, and the chain is rolled back below the rejected header. The node also records the rejection: header import refuses that header from then on, and a later pivot that descends from it is refused whatever window that cycle checks. The record is kept in memory and in the database, so it outlives a restart once it is stored; if the database refuses the write, the node logs a warning and refuses the header until it restarts. A rewind to a block below the rejected header, for example with `debug_setHead`, clears the record, and a record below `tipValidatorOrderBlock` is ignored, so moving or removing the fork lifts it. A condition of this node, such as a missing snapshot, header or block body, or a clock behind the header's timestamp, ends the cycle without blaming the peer. The check runs after the pivot's state sync, so a rejection comes late and the next cycle starts the state sync over.
- Older epoch switches keep the trust fast sync already places in history below its pivot. Their proposer signatures and quorum certificates are still verified against the list each header carries, so a reordered list there needs a chain that a supermajority of that list signed, and fast sync accepts it the way it accepts that chain's transactions and validator set, without deriving them again. The window check does not prove the validator set either: a forged chain that starts below the window also supplies the gap block state inside it. To check every epoch switch from the fork on, use full sync.

## Prague / EIP-2935

The history storage contract at `HistoryStorageAddress` records the hashes of the last 8,191 blocks so that contracts can read them; `blockhash` itself still answers for 256 blocks only. What follows is how the contract gets into the state, which is where this chain differs from upstream go-ethereum.

- EIP-2935 specifies that the account is created by a presigned synthetic deployment transaction, sender `0x3462413Af4609098e1E27A490f554f260213D685`, transaction hash `0x67139a552b0d3fffc30c0fa7d0c20d42144138c8fe07fc5691f09c1cce632e15`. Upstream go-ethereum carries no deployment code of its own: the account exists once that transaction is included in a block, and the bundled mainnet and sepolia genesis allocations do not contain it.
- XDPoSChain does not use that transaction. Block processing deploys the contract itself at the Prague activation block, only when the code is missing, as a state change just before the system call that stores the parent hash. The account ends up the same either way, `Nonce: 1` with `Code: HistoryStorageCode` and exempt from EIP-161 cleanup; the developer genesis predeploys it, so that step is a no-op there.
- On a network that activates Prague above block zero, the ring buffer starts with one entry, the parent hash of the activation block, and every following block adds one more; a network that activates it at block zero starts with an empty ring and begins filling at block 1. The window takes 8,191 blocks after activation to fill, and any slot not yet written reads back as zero. EIP-2935 states the same under its activation scenarios and requires every other slot to be `0`.
- A one-time catch-up runs in the same step whenever the code is missing at a block at or after activation, for example after a state restore. It fills what it can still resolve out of the last 8,191 blocks and skips the slots whose headers are pruned or unavailable. This has no counterpart upstream, where EIP-2935 never has the contract absent after activation. Upgrading to this binary does not trigger a backfill of its own, and a node that already has the code never enters the branch.
- Two further local deviations, neither reachable today: a failed system call, or code at the address that differs from `HistoryStorageCode`, panics instead of being ignored as upstream does, and the call keeps the 30,000,000 gas limit EIP-2935 prescribes, with no counterpart to the state budget upstream adds to system calls from Amsterdam on.
- If you maintain a custom genesis and want predeployment, add an account entry for `HistoryStorageAddress` with `Nonce: 1` and `Code: HistoryStorageCode`.

## Base Fee Burn

From `tipBaseFeeBurnBlock` the base fee part of an ordinary transaction fee is burned and only the tip reaches the fee recipient; an executed special transaction to the randomize contract or to the block signers credits no recipient and may carry a gas price below the base fee, so only its charge leaves circulation, while from `TIPSigning` on a block-signer transaction pays no fee and uses no gas. Above `tipTRC21FeeBlock` that recipient is the owner of the masternode that proposed the block: the registered owner keeps the whole fee, base fee included, before the fork, and only the tip from `max(tipBaseFeeBurnBlock, tipTRC21FeeBlock + 1)` on. At or below `tipTRC21FeeBlock` the recipient is the coinbase, which already receives the tip alone under EIP-1559; see [ADR-0007](adr/0007-burn-the-base-fee.md).

- The rule is keyed on the new optional chain-config field `tipBaseFeeBurnBlock`. Mainnet and localnet leave it unset; devnet schedules it at `1782900` and testnet at `87065000`, so a devnet or testnet node built from this code burns the base fee from that block. A custom network that schedules the field must also declare `tipTRC21FeeBlock`, `gas50xBlock` and the system contract addresses; omitted values are rejected at startup. The field is not part of the legacy narrow custom backfill, so a custom config that omits it does not inherit it; a config that reuses the Localnet chain ID takes the full Localnet defaults instead, so the declaration requirement above does not apply to it. A same-hash override on a built-in genesis with another chain ID is a custom network too: built-in hydration does not exempt it.
- The fork requires `eip1559Block`, `tipTRC21FeeBlock` and `gas50xBlock` at or before its own height, so a sponsored transaction is priced at the tier and its charge equals the base fee. It has no ordering requirement against `osakaBlock`, so it can be scheduled independently of the upstream fork sequence. The first block whose owner branch pays only the tip is `max(tipBaseFeeBurnBlock, tipTRC21FeeBlock + 1)`; the coinbase branch already pays only the tip under EIP-1559, so a shared activation height is exact there too.
- When a network schedules the fork, upgrade every node before that height. An unupgraded node credits the base fee to the owner and rejects blocks produced by upgraded nodes. The new height enters `GatherForks` only on the upgraded binary, so the fork filter separates the two versions once an upgraded node's head reaches that height; before then both sides announce the same checksum, and a matching checksum connects the two even when their announced next forks differ. If the burn height coincides with a fork the old binary already knows, the fork ID is unchanged and the handshake does not separate them early. A burn height of 0 falls in the same bucket for a different reason: `GatherForks` drops forks scheduled at block 0, so an upgraded node and an older one that share a genesis and the other heights have an identical fork ID and the handshake does not separate them either. The two versions then reject each other's blocks through block and state validation from the first block that pays a registered owner at or after the burn fork: the activation block itself when it already takes the owner branch, or the block after it when the burn height equals `tipTRC21FeeBlock`, because that activation block still pays the coinbase.
- A built-in network that schedules the height later will hydrate stored configs missing the key from the built-in config. Operators must upgrade before activation; an explicit `null` in a custom config keeps the switch disabled and does not trigger the declaration check.
- The all-forks development and test configs (`AllEthashProtocolChanges`, `AllDevChainProtocolChanges`, `AllCliqueProtocolChanges` and the `Test*` configs) set the height to 0, so the simulated backends and `--dev` burn the base fee from genesis. `cmd/evm` carries the same config, but its `run` command executes the message through `runtime.Call` or `runtime.Create`, which apply no transaction gas charge, so no base fee is burned there. Their shape stays "every fork at block 0"; only the built-in networks above leave the field unset.
- `eth_getTokenStats` reports `v2.burned` as a checkpointed cumulative total: the value stored at an epoch's checkpoint is the previous non-zero total plus `baseFee × gasUsed` summed over the buffer epoch, from the first epoch switch to the block before the paying checkpoint. The supply tracer reports `burn.1559` as that product for the block it traces. From the burn fork on the per-block increment matches the burn for blocks at or after the fork and for transactions paid in XDC, whose block proposer owner is registered and that are not special transactions to the randomize contract or the block signers, which, when executed (a randomize transaction, or a block-signer transaction before `TIPSigning`), bypass the fee-cap check and pay a charge no account receives, so the figure matches only when their gas price equals the base fee: above it they are understated by the tip, below it they are overstated by the difference, and a zero-price one pays nothing while the figure counts the whole base fee; from `TIPSigning` on a block-signer transaction pays no fee and reports no gas used, so it moves neither figure; for the earlier blocks above `tipTRC21FeeBlock` it is nominal for ordinary transactions, because the base fee was paid out instead, while an executed special transaction is credited to no account before the fork either, so the same comparison against the base fee applies to it at every height; at or below that height the figure was already exact for ordinary transactions, because the base fee was either not yet in the header or burned through the coinbase branch — except when `eip1559Block` and `tipTRC21FeeBlock` coincide: that block already carries a base fee but still takes the coinbase branch, so a zero-price special transaction there is counted in full, the same exception the fork blocks carry. Above `tipTRC21FeeBlock`, when the owner is not registered nothing is credited back, so the whole `gasPrice × gasUsed` leaves circulation and the figure understates the burn by the tip. The base fee is the active gas tier price, so a transaction priced at that tier leaves a zero tip and pays the owner nothing; the pool's minimum tip is also zero. For TRC21-sponsored transactions no XDC gas charge is withdrawn from the sender: the charge comes out of the token's fee capacity, which block processing debits from the issuer's XDC balance. From `max(tipBaseFeeBurnBlock, tipTRC21FeeBlock + 1)` on the owner branch pays only the tip and the TRC21 gas price is the base fee of the tier, so the reported burn covers those transactions as well; when `tipBaseFeeBurnBlock` and `tipTRC21FeeBlock` share a height, that activation block still takes the coinbase branch, whose EIP-1559 tip is zero there as well, so the figure is exact there too. The cumulative `v2.burned` keeps the nominal values it recorded above `tipTRC21FeeBlock` and before the fork, so it does not become an exact actual-burn total at the fork; only its increments do, and the increment of the checkpoint that straddles activation still carries the nominal part of the blocks before the fork.
- Once a network has passed the fork, giving the base fee back to the owner is another consensus change: it needs a new fork height and another coordinated upgrade. No chain-config value turns the rule off.

## Parole Counts Distinct Signed Blocks

From `tipUpgradePenaltyBlock` on, a penalised candidate leaves the penalty list once it has been penalised for `limitPenaltyEpoch` epochs in a row and has signed at least `minimumSigningTx` merge-sign blocks in the epoch before the switch. Each signed block now counts once per signer. Earlier binaries counted every signing transaction, so repeated signatures of one block added up.

- The penalty list is consensus data: at every epoch switch `verifyHeader` recomputes it and rejects a header whose `Penalties` differ. The new count has no fork height of its own.
- Mainnet leaves `tipUpgradePenaltyBlock` unset and is not affected.
- Localnet sets `tipUpgradePenaltyBlock` to 0, so it runs the new count from genesis. A localnet or custom network that already has history past its `tipUpgradePenaltyBlock` is affected the same way as testnet and devnet; its history was not checked.
- On testnet both rules give the same penalty list at every epoch switch from 83,600,502 to 86,337,900, so this binary accepts that history. Devnet history was not checked.
- On testnet, devnet and any other network past its `tipUpgradePenaltyBlock`, upgrade every node, masternodes and full or RPC nodes alike, together between two epoch switches. Every node recomputes the penalty list when it imports an epoch-switch block, so a node on an earlier binary disagrees whenever a parolee reaches `minimumSigningTx` only by counting repeated signatures, and the two versions then reject each other's epoch-switch block.

## HTTP/WS RPC Defaults

The HTTP and WebSocket RPC defaults are loopback-only. A node that exposes RPC to a network must opt in explicitly.

| Flag | New default | Previous default |
| --- | --- | --- |
| `--http-addr` | `127.0.0.1` when `--http` is given without an address | `0.0.0.0` |
| `--http-corsdomain` | empty, so no CORS header is sent | `*` |
| `--http-vhosts` | `localhost` | `*` |
| `--ws-addr` | `127.0.0.1` when `--ws` is given without an address | `0.0.0.0` |
| `--ws-origins` | empty, so only `http://localhost` and `http://<hostname>` are accepted | `*` |

Deployment scripts that need a public or domain-facing endpoint must set the values explicitly, for example:

```text
--http --http-addr 0.0.0.0 --http-corsdomain "*" --http-vhosts "*"
--ws --ws-addr 0.0.0.0 --ws-origins "https://app.example.com"
```

The legacy aliases (`--rpcaddr`, `--rpccorsdomain`, `--rpcvhosts`, `--rpcapi`, `--wsaddr`, `--wsorigins`, `--wsapi`, and `--rpc` for `--http`) keep working and count as explicitly set.

Two details matter when remote access is re-enabled:

- The virtual-host check only covers host names: a request whose `Host` header is an IP address is always served. Reaching RPC by domain therefore needs that domain in `--http-vhosts`, and binding to `0.0.0.0` also exposes the IP form.
- Browser WebSocket clients from an origin other than `localhost` or the node hostname must be listed in `--ws-origins`; otherwise the handshake is rejected.

Explicit CLI flags, environment variables (`XDC_HTTP_ADDR`, ...) and TOML values now take precedence over the flag defaults; a TOML `HTTPHost`, `HTTPCors`, `HTTPVirtualHosts`, `HTTPModules`, `WSHost`, `WSOrigins` or `WSModules` value is no longer overwritten when the corresponding flag is absent. A TOML module list that enables a namespace outside the default `eth,net,txpool,web3,XDPoS` set — `admin` or `personal`, for example — now exposes that namespace. An empty module list is treated as every namespace, so it is reported too. The startup warning names such a list unless the corresponding `--http-api` or `--ws-api` flag is set.

### Configuration Files Written By Older Releases

A TOML file produced by `XDC dumpconfig` from a release before this change carries the old defaults: `HTTPCors`, `HTTPVirtualHosts` and `WSOrigins` were always serialized, so even a dump taken without `--http` or `--ws` pins them to `["*"]`, and a dump taken with `--http` or `--ws` also pins `HTTPHost` or `WSHost` to `0.0.0.0`. Because TOML values now take precedence over the flag defaults, such a file re-enables the wide surface and the new defaults never apply. A pinned `HTTPHost` or `WSHost` also starts that server without the `--http` or `--ws` flag. `HTTPModules` and `WSModules` are always serialized too, so a hand-edited file that lists `admin` or `personal` keeps exposing them.

The node warns at startup when the pinned values take effect, naming the offending keys. Any listener host other than `localhost` or a loopback IP is reported, so `0.0.0.0`, `::` and explicit external addresses or host names are covered. Repeating a value through its flag, such as `--http-addr 0.0.0.0`, acknowledges it and silences the warning.

Audit the file before upgrading and remove or adjust the listed keys:

```text
grep -nE '^[[:space:]]*(HTTPHost|HTTPCors|HTTPVirtualHosts|HTTPModules|WSHost|WSOrigins|WSModules)[[:space:]]*=' <datadir>/config.toml
```

A removed `HTTPHost` falls back to `127.0.0.1` when `--http` is given, a removed `HTTPCors`, `HTTPVirtualHosts` or `WSOrigins` restores the safe defaults described above, and a removed `HTTPModules` or `WSModules` restores the default `eth,net,txpool,web3,XDPoS` set. Alternatively, regenerate the file with `XDC dumpconfig` from this release.

## XDPoS v2 Highest Voted Round

A masternode records the highest XDPoS v2 round it has voted in, under the chain database key `XDPoSV2HighestVotedRound`, before it signs the vote, and loads it at startup. A restarted node therefore does not vote a second time in a round it already voted in (CertiK finding XDC-14). Only the round is recorded, not the hash of the block voted for.

- Upgrade: a database written by an older binary has no record, and the node starts as if it had never voted, which is what every node did before this change. The record appears with the first vote. An older binary ignores the key, so a downgrade needs no migration.
- Copied data directories: the record belongs to the node that wrote it, and a copy of its `chaindata` carries it along. On the same network it is a lower bound on the current round and has no effect; if that network has since rolled back, clear it with `--set-head` as described below.
- Durability: the record is written without an fsync. It survives a process restart, including a crash or a kill, but a machine crash or power loss can lose the latest write.
- Unreadable record: when the record exists but cannot be read, or is not 8 bytes long, the node keeps syncing and relaying blocks but does not vote. It logs `The highest voted round on disk cannot be read` at error level at startup and on every vote it refuses, and counts each refused vote in the `consensus/voted-round-unavailable` metric. The same metric counts votes dropped because the record could not be written; the node then tries again with the next proposal.

### `--set-head` clears the record

Starting the node with `--set-head` clears the record, on disk and in the engine, once the rollback has completed. A coordinated rollback of all masternodes, as used in incident recovery, replays rounds the nodes have already voted in; with the record kept, every node would refuse those proposals and rounds would advance only through timeouts until they passed the recorded round. Automatic rewinds keep the record: startup repair, the rewind for a changed chain config and `debug_setHead`. If clearing fails, the node does not start and reports `fail to clear the highest voted round after rollback`; if it stops between the rollback and the clearing, start it again with `--set-head` set to the block number the rollback reached, the `target` in the `Start rollback` and `Rollback completed` log lines. The head already sits at that block, so the retry rolls back nothing and only clears the record.

Do not retry with a negative value. A negative value counts back from the current head, and after a completed rollback that is the rolled back head: retrying `--set-head -10` on a node rolled back from 100 to 90 rolls it back again, to 80.

A node whose head is the genesis block cannot clear the record with `--set-head`: `0` is rejected, and every negative value reaches below genesis. Stop the node and delete the key from its chain database instead:

```sh
XDC db delete --datadir <datadir> XDPoSV2HighestVotedRound
```

Clearing the record also removes the protection for the rounds this node voted in before it stopped, so do not use `--set-head` on a single node as a routine restart.

### Recovery from an unreadable record

Make sure the network has moved past the rounds this node may have voted in, for example that the chain head has advanced while the node was stopped, then start the node once with `--set-head -1`. That rolls back one block, which the node imports again, and clears the record; the node votes again from the next round it is offered. If the node stops before the record is cleared, retry with the absolute block number as described above, not with `-1` again; at genesis, delete the key with `XDC db delete` instead.

## V2 Switch Block Pins

The first v2 epoch starts from the masternode list in the v2 switch header. The hashes of the XDC mainnet and Apothem switch headers are now built in:

| Network | Chain ID | Switch block | Pinned hash |
|---|---|---|---|
| XDC mainnet | 50 | 80370000 | `0x83b8e385682ca0faa29e0cc4dbf7de08512ec36bc7d4f0cf173ca5a6dbf034dc` |
| Apothem | 51 | 56828700 | `0x5ac967a20d0826edb4e50d0d6ceb6c2f3ae3356b43b28b307756e42e0bd35905` |

Header verification refuses any other block at that height with `v2 switch block does not match the pinned hash`, at every verification level, and the first v2 snapshot is built only from the pinned header. A pin applies only to its chain ID with the same switch block, so a custom chain that reuses chain ID 50 or 51 with another switch block is not affected.

- Apothem imports its v1 headers without full verification, so even a full sync does not compare checkpoint signer lists. Without the pin, the switch header's masternode list would come from whichever peer served it.
- XDC mainnet fully verifies v1 headers on a full sync. Its pin covers a database whose v1 headers were imported without full verification, such as one built by a fast sync without a pinned pivot: a switch header there that is not the canonical one is now refused instead of followed, and the node has to be resynchronised.

Devnet (chain ID 551) is not pinned: several devnets share its chain ID and switch block with different genesis blocks.

The first v2 snapshot is also checked against the switch header on every read. It is stored under the hash of its gap block, which a different switch header above the same gap block does not change, so a snapshot whose masternodes differ from the canonical switch header is rebuilt from that header. A switch header that is not yet canonical, such as one in a batch still under verification, gets a snapshot for that check only.

Nodes on the canonical mainnet and Apothem chains are not affected. Other chains pin no switch block.

## Filter-Map Log Index Configuration and Downgrades

The filter-map log index is opt-in: `LogHistory` must be set to a positive block count (for example with `--history-logs` or `LogHistory` under `[Eth]`) to maintain the index. `LogHistory` is a retention target, not a cap on disk usage or backfill: even with a small `LogHistory`, the indexer still backfills from genesis on XDC and prunes only whole epochs, so operators should size disks for the full index rather than for the retention window. Starting without a positive `LogHistory`, including a restart with the option missing from the config, keeps indexing disabled and deletes any saved filter maps, so the next enabled start rebuilds the index from genesis. `--history-logs-disable` also deletes saved filter maps on startup; `--history-logs` only sets the retention target and does not clear an explicit `LogNoHistory = true` in the config, so pass `--history-logs-disable=false` to override the config. `--history-logs-export` (`LogExportCheckpoints` under `[Eth]`) writes checkpoints when indexing is enabled and XDPoS v2 finality is available.

`dumpconfig` omits default and empty values for the log-index fields listed here, including `LogNoHistory = false`, so an exported config only contains those fields when they are set explicitly. Older binaries reject unknown TOML fields. Before downgrading, remove any explicitly configured `LogHistory`, `LogNoHistory`, and `LogExportCheckpoints` fields from the configuration file, and remove `--history-logs`, `--history-logs-disable`, and `--history-logs-export` from service commands or launcher scripts; otherwise the older binary exits while loading the configuration or flags. The legacy bloom index deleted on the first upgraded start must also be rebuilt by the older binary or restored from a pre-upgrade datadir snapshot. Deleting the legacy bloom index or saved filter maps removes the keys logically, but LevelDB may retain the freed space in its files until compaction; to reclaim disk space sooner, stop the node and run the offline `XDC db compact` command, which can take a very long time and may corrupt the database if interrupted.

The RPC limit flags already existed before this upgrade: `--rpc-rangelimit` defaults to 5000 (maximum `toBlock - fromBlock`), enforced by `eth_getLogs` and `eth_getFilterLogs`, and `--rpc-logquerylimit` defaults to 1000 (maximum addresses or topic alternatives per search position), enforced by `eth_getLogs`, `eth_newFilter`, and `eth_subscribe("logs")`. The `eth` filter API previously received only `LogCacheSize`, so these configured limits were not enforced by that API. This upgrade starts enforcing both limits: requests beyond either limit are rejected with `-32602` unless the operator raises the limit or disables it with `0`, so adjust clients or configuration before upgrading; over-limit log-query rejections previously returned a plain error. Pending log support is removed: `eth_getLogs`, `eth_newFilter`, and `eth_subscribe("logs")` reject pending block bounds with `-32602`; `eth_getFilterLogs` takes a filter ID and returns `filter not found` for an unknown ID, and a pending-log filter cannot be installed. Update clients to query mined blocks (such as `latest`) rather than `pending`; finality is not required. Notifications buffered before a subscription is activated are limited to 1 MiB per notifier and 1 MiB across the connection; exceeding either limit drops the buffer and closes the connection, ending its subscriptions. Send subscription requests separately from slow batch calls, and resubscribe after reconnecting. The per-task matcher timing metric is now `filtermaps/match/tasktime` instead of `filtermaps/match/epochtime`; update dashboards that reference the old name.
