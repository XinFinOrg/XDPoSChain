# XDC Subnets (Unified Mainnet Headers)

XDPoSChain natively supports running permissioned XDC subnets behind
`XDPoS.isSubnet: true` using the **standard XDPoS mainnet header RLP and JSON
layout** combined with the subnet's **block-numbered epochs, slot-7 validator
contract, and gap-block penalty rules** (see
[ADR-0008](../adr/0008-subnet-consensus.md)).

Because unified subnets use standard XDPoS mainnet headers (carrying optional
`baseFee`), new subnets support **EIP-1559, `TIPBaseFeeBurn`, Cancun, Prague,
Osaka, and Amsterdam** from genesis and work natively with Go `ethclient`,
`eth_subscribe("newHeads")`, and `eth_simulateV1`.

## Consensus & Header Rules

| Aspect | Mainnet XDPoS v2 | Unified Subnet (`isSubnet: true`) |
| --- | --- | --- |
| Header RLP & JSON | Standard XDPoS (`validators`, `validator`, `penalties` as bytes / `hexutil.Bytes`, optional `baseFee`) | **Identical to Mainnet** |
| Modern EVM forks | EIP-1559, `TIPBaseFeeBurn`, Cancun, Prague, Osaka, Amsterdam | **Identical to Mainnet** (all allowed from block 0) |
| Engine start | `V2.SwitchBlock` | Genesis (`SwitchBlock = 0`, `SwitchEpoch = 0`) |
| Epoch numbering | Round-based (`SwitchEpoch + round / Epoch`) | Block-numbered (`number / Epoch`; switch at `number % Epoch == 0`) |
| Validator contract | `XDCValidator` candidates at slot 8 | Permissioned grandmaster `XDCValidator` candidates at **slot 7** |
| Penalties | Computed at epoch switch (`HookPenalty`) | Computed at **gap block** (`n % Epoch == Epoch - Gap`, 15/150 comeback window), carried over from the current epoch's switch header, published in the **next epoch switch header** (`header.Penalties`) |
| Epoch switch `validators` | Candidates minus penalties, exact order from `tipValidatorOrderBlock` | Candidates minus penalties, exact order (`tipValidatorOrderBlock = 0`) |
| `gap+1` block | None | **None** (no `nextValidators` field) |
| Rewards | Flat or tiered forks | Flat legacy masternode reward (`TIPNoHalvingMNRewardBlock = 0`, tiered forks unset) |

## Chain Config Requirements

`params.checkSubnetConfig` enforces the following invariants when
`XDPoS.isSubnet` is `true` (and subnet configs are never backfilled from
Localnet defaults):

- `XDPoS.v2.switchBlock` must be `0` and `XDPoS.v2.switchEpoch` must be `0`.
- `1 <= XDPoS.gap <= XDPoS.epoch - 2` (so the first gap block is at height
  `>= 2`, leaving at least block 1 mined before the first penalty walk).
  These are only the structural bounds. The penalty walk counts mined blocks in
  segments of `epoch - gap` and `gap` blocks (`epoch - gap - 1` in the first
  epoch) and penalizes every masternode that mined none in a segment. Choose
  both so that `gap` and `epoch - gap - 1` are at least the number of active
  masternodes, with room for skipped rounds; otherwise honest masternodes are
  penalized because they never had a turn. The config check cannot enforce
  this, because `maxMasternodes` is a cap and not the actual count.
- `tipSigningBlock` must be `0`: as on legacy subnets, every signing
  transaction counts from genesis, whatever its receipt. A genesis that omits
  it is rejected, because an unset fork block means the fork never activates.
- `tipValidatorOrderBlock` must be `0`, so the `validators` of an epoch switch
  are compared in order from genesis, both in full verification and in the
  check fast sync runs below its pivot. A genesis that omits it is rejected.
- `TIPNoHalvingMNRewardBlock` must be `0`; `TIPFixedRewardBlock`,
  `TIPProportionalRewardBlock`, and `TIPEpochHalvingBlock` must be unset.
- Every `XDPoS.v2.allConfigs[round].maxMasternodes` must be positive.
- As on every XDPoS chain, the config must also set `XDPoS.maxMasternodesV2`,
  `tipTRC21FeeBlock`, `gas50xBlock`, the four system contract addresses, and the
  Ethereum forks from Homestead to Shanghai. Use block `0` for the forks. The genesis the subnet generator writes lacks several of these, and its
  Homestead to Byzantium blocks are not `0`, so edit it by hand.
- Optional metadata fields `XDPoS.networkName` and `XDPoS.denom` are exposed by
  `XDPoS_networkInformation` and omitted when empty.

## Docker Startup (`cicd/subnet/start.sh`)

Mounting a subnet genesis at `/work/genesis.json` with `NETWORK` unset (or
`NETWORK=subnet`) automatically selects `cicd/subnet/start.sh`:

- **RPC security defaults (matching mainnet):** HTTP-RPC and WS-RPC are
  **disabled by default** (`--http=false`, `--ws=false`). Set
  `ENABLE_RPC=true` and/or `ENABLE_WS=true` to opt in, with
  `ALLOWED_ORIGINS` / `RPC_VHOSTS` defaulting to `localhost` and the listeners
  bound to `127.0.0.1` inside the container. Set `RPC_ADDR` / `WS_ADDR` to serve
  other hosts. The validator account is unlocked, so never let untrusted
  networks reach these ports.
- **Key & restart safety:** `PRIVATE_KEY` is imported via a `0600` temp file
  cleaned up by an `EXIT` trap; the normalized validator address is persisted
  in `$DATA_DIR/.validator-wallet` and verified against the keystore on
  restarts; genesis initialization is gated on `$DATA_DIR/.genesis-initialized`;
  and `XDC` is launched via `exec` so `SIGTERM` flushes state cleanly.
- **Sync mode:** fast sync on a subnet, as on every XDPoS network, needs a
  pinned pivot (`--fastsyncpivotnumber`, `--fastsyncpivothash`,
  `--fastsyncpivotroot`). The script does not pass these flags, so
  `SYNC_MODE=fast` falls back to a full sync from genesis.

## Cross-Repo Contract Spec (Downstream Migration)

Downstream repositories migrating from legacy `XDC-Subnet` 19-field headers to
unified mainnet headers must apply the following contract:

### 1. `XDC-CSC` (Checkpoint Smart Contract)

- Parse standard XDPoS v2 mainnet header RLP:
  - 18 fields when `baseFee` is absent (pre-EIP-1559), 19 fields when
    `baseFee` is present (EIP-1559 and later).
  - Index `15`: `validators` as a packed byte string (`20 * N` bytes,
    concatenated 20-byte addresses) instead of an RLP address list.
  - Index `16`: `validator` (65-byte proposer seal).
  - Index `17`: `penalties` as a packed byte string (`20 * M` bytes) instead of
    an RLP address list.
  - Index `18` (optional): `baseFee` (RLP big-endian unsigned integer, omitted
    when pre-EIP-1559).
- Remove `nextValidators` / `gap+1` header parsing; active epoch validator sets
  and penalties are read solely from epoch-switch headers (`number % Epoch == 0`).

### 2. `XDC-Relayer`

- Submit standard `EncodedRLP` headers from `XDPoS_getV2BlockByNumber` directly
  to the updated `XDC-CSC` (no subnet-specific RLP rewriting).
- When reading `validators` or `penalties` from JSON-RPC (`eth_getBlockByNumber`
  / `eth_getBlockByHash`), decode packed hex strings (`"0x..."`, 20 bytes per
  address) instead of JSON address arrays.
- Read `NetworkName` and `Denom` from `XDPoS_networkInformation` as before.

### 3. Nethermind (`XDPoSSubnet`)

- Replace `XdcSubnetHeaderDecoder` (19-field custom RLP) with standard mainnet
  `XdcHeaderDecoder` (supporting optional `BaseFee`) and standard mainnet
  hex-string JSON-RPC DTOs for `validators` / `penalties` (dropping
  `nextValidators`).
- Keep Option B subnet consensus rules: block-numbered epochs
  (`number % Epoch == 0`), slot-7 validator contract candidates, and
  `SubnetPenaltyHandler` (15/150 comeback window) — updating penalty carry-over
  to read `header.Penalties` from the current epoch's switch header instead of
  `gap+1`, and publishing `header.Penalties` in epoch-switch headers instead of
  `gap+1`.
- Keep the order-sensitive `SequenceEqual` comparison of epoch-switch
  `Validators` in `XdcSubnetSealValidator`: `XDPoSChain` rejects a subnet epoch
  switch whose `Validators` are the computed set in a different order, because
  that order sets the leader of every round in the epoch.

### 4. `Subnet-Deployment` Generator & `subnet-stats-service`

- **`Subnet-Deployment`:** emit `"isSubnet": true` in `config.XDPoS` and
  `"tipSigningBlock": 0` and `"tipValidatorOrderBlock": 0` in `config`, with modern EVM fork blocks (`eip1559Block`, `tipBaseFeeBurnBlock`, `cancunBlock`,
  `pragueBlock`, `osakaBlock`, `amsterdamBlock`) set to `0` (or desired
  heights), and pass `ENABLE_RPC=true` / `ENABLE_WS=true` explicitly in Docker
  Compose templates for nodes that serve RPC, with `RPC_ADDR` / `WS_ADDR` set to
  the interface to serve.
- **`subnet-stats-service`:** parse `validators` and `penalties` from block
  headers as packed hex strings (`"0x..."`, 20 bytes per address) rather than
  JSON address arrays, and stop relying on `nextValidators`.
