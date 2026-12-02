---
status: proposed
---

# Burn the base fee from Osaka and pay the tip to the masternode owner

XDC fills the EIP-1559 header base fee with the fixed tier price, but after `TIPTRC21FeeBlock` the whole fee, base fee included, goes to the block proposer's owner, so nothing is burned while `eth_getTokenStats` and the supply tracer already report `baseFee × gasUsed` as burned. From Osaka the base fee part of every transaction fee is credited to nobody and only the tip goes to the owner. The tip is clamped at zero and subtracted only when the block context carries a base fee, both as guards: no production path prices a transaction below the base fee or runs Osaka without one, and a negative credit would be written straight into the owner's balance.

## Considered options

- Redefine the rule at `EIP1559Block`: rejected, mainnet already has post-EIP-1559 blocks.
- A dedicated XDC fork slot: rejected, it needs a new chain-config field, genesis files, backfill and a fork-filter entry, and the fork sequence rule already guarantees that Osaka comes after EIP-1559. The price is that burn cannot be scheduled ahead of Osaka on any network.
- Credit the base fee to a burn address: rejected, it shows up as a balance and needs no account to be burned.
- Pay the tip to the coinbase (upstream behaviour): rejected, the coinbase is the masternode candidate account, which is why `TIPTRC21FeeBlock` pays the owner.

## Consequences

- Owner fee income drops by the base fee share. Measured on mainnet on 2026-11-25 at Gas50x: 4.26 XDC per epoch of 9.74 XDC fees, 0.095% of block rewards; 4.7% at Gas2500x.
- `eth_getTokenStats.v2.burned` and the supply tracer become exact from Osaka on; earlier epochs stay nominal.
- Osaka already passed on devnet at `1218600`, so the change is retroactive there: devnet is reset rather than replayed from genesis.
- Old binaries know Osaka too, so the fork filter keeps them connected; every operator has to upgrade before Osaka.
- Once a network has passed Osaka, restoring the base fee to the owner is another consensus change: it needs a new fork height and another coordinated upgrade. No chain-config value turns it off.
