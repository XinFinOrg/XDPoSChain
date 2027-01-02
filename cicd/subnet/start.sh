#!/bin/bash
# Starts a subnet node. It takes the environment of the XDC-Subnet image
# (xinfinorg/xdcsubnets), so subnet deployments, such as the ones the subnet
# generator writes, can run this image unchanged:
#
#   PRIVATE_KEY            hex key of the node (required on first start)
#   NETWORK_ID             network id (default 102)
#   BOOTNODES              comma separated enode URLs
#   PORT, RPCPORT, WSPORT  p2p, HTTP-RPC and WS-RPC ports (30303, 8545, 8555)
#   ENABLE_RPC, ENABLE_WS  opt-in HTTP/WS RPC ("true" to enable; disabled by default)
#   RPC_ADDR, WS_ADDR      HTTP/WS listen interface when enabled (default 127.0.0.1)
#   ALLOWED_ORIGINS        HTTP CORS domain and WS origins when enabled (default localhost)
#   RPC_VHOSTS             HTTP virtual hosts when enabled (default localhost)
#   RPC_API                HTTP and WS API modules (default db,eth,net,txpool,web3,XDPoS)
#   STATS_SERVICE_ADDRESS  ethstats host:port, with STATS_SECRET and INSTANCE_NAME
#   SYNC_MODE, GC_MODE, LOG_LEVEL, GASPRICE, GASLIMIT, EXTIP
#
# The genesis is read from /work/genesis.json and must enable the subnet rules
# with "isSubnet": true in its XDPoS config.
set -euo pipefail

DATA_DIR="${DATA_DIR:-/work/xdcchain}"
GENESIS="${GENESIS:-/work/genesis.json}"
PWD_FILE="${PWD_FILE:-/work/.pwd}"
XDC_BIN="${XDC_BIN:-XDC}"
WALLET_FILE="$DATA_DIR/.validator-wallet"
INIT_MARKER="$DATA_DIR/.genesis-initialized"

if [ ! -f "$GENESIS" ]; then
  echo "No genesis at $GENESIS" >&2
  exit 1
fi

mkdir -p "$DATA_DIR"

keyfile=""
tmp_datadir=""
cleanup() {
  if [ -n "$keyfile" ]; then
    rm -f "$keyfile"
  fi
  if [ -n "$tmp_datadir" ]; then
    rm -rf "$tmp_datadir"
  fi
}
trap cleanup EXIT

normalize_wallet() {
  local raw
  raw=$(printf '%s' "$1" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
  raw="${raw#xdc}"
  raw="${raw#0x}"
  printf '%s' "$raw"
}

keystore_wallets() {
  "$XDC_BIN" account list --datadir "$DATA_DIR" | awk -F '[{}]' 'NF >= 2 {w=tolower($2); sub(/^(xdc|0x)/, "", w); print w}'
}

# The list is captured first: piping it into grep -q can kill the writer with
# SIGPIPE, and pipefail would then report a match as a failure.
has_wallet() {
  local wallets
  wallets=$(keystore_wallets) || return 1
  grep -Fxq "$wallet" <<< "$wallets"
}

wallet=""
if [ -f "$WALLET_FILE" ]; then
  wallet=$(normalize_wallet "$(cat "$WALLET_FILE")")
  if [[ ! "$wallet" =~ ^[0-9a-f]{40}$ ]]; then
    echo "Invalid saved validator wallet in $WALLET_FILE" >&2
    exit 1
  fi
  if ! has_wallet; then
    echo "Saved validator wallet $wallet not found in keystore under $DATA_DIR" >&2
    exit 1
  fi
elif [ -n "${PRIVATE_KEY:-}" ]; then
  keyfile=$(mktemp)
  chmod 600 "$keyfile"
  printf '%s\n' "${PRIVATE_KEY#0x}" > "$keyfile"
  set +e
  import_out=$("$XDC_BIN" account import --password "$PWD_FILE" --datadir "$DATA_DIR" "$keyfile" 2>&1)
  import_rc=$?
  set -e
  if [ "$import_rc" -eq 0 ]; then
    raw_wallet=$(printf '%s\n' "$import_out" | awk -F '[{}]' 'NF >= 2 {print $2; exit}')
  elif printf '%s\n' "$import_out" | grep -qi "already exists"; then
    # Key is already in $DATA_DIR's keystore (e.g. legacy datadir without
    # .validator-wallet or interrupted first boot). Derive its exact address
    # via an isolated temporary datadir and verify it is in $DATA_DIR's keystore.
    tmp_datadir=$(mktemp -d)
    chmod 700 "$tmp_datadir"
    raw_wallet=$("$XDC_BIN" account import --password "$PWD_FILE" --datadir "$tmp_datadir" "$keyfile" | awk -F '[{}]' 'NF >= 2 {print $2; exit}')
    rm -rf "$tmp_datadir"
    tmp_datadir=""
  else
    printf '%s\n' "$import_out" >&2
    exit "$import_rc"
  fi
  rm -f "$keyfile"
  keyfile=""
  wallet=$(normalize_wallet "$raw_wallet")
  if [[ ! "$wallet" =~ ^[0-9a-f]{40}$ ]]; then
    echo "Failed to parse validator wallet address from account import." >&2
    exit 1
  fi
  if [ "$import_rc" -ne 0 ]; then
    if ! has_wallet; then
      echo "Validator wallet $wallet already-exists error did not match keystore under $DATA_DIR" >&2
      exit 1
    fi
  fi
  (umask 077 && printf '%s\n' "$wallet" > "$WALLET_FILE")
else
  accounts=$(keystore_wallets)
  account_count=$(printf '%s\n' "$accounts" | awk 'NF {c++} END {print c+0}')
  if [ "$account_count" -ne 1 ]; then
    echo "PRIVATE_KEY is unset and $WALLET_FILE is missing (found $account_count keystore accounts)." >&2
    exit 1
  fi
  wallet=$(normalize_wallet "$(printf '%s\n' "$accounts" | awk 'NF {print; exit}')")
  if [[ ! "$wallet" =~ ^[0-9a-f]{40}$ ]]; then
    echo "Failed to parse validator wallet address from keystore." >&2
    exit 1
  fi
  (umask 077 && printf '%s\n' "$wallet" > "$WALLET_FILE")
fi

if [ ! -f "$INIT_MARKER" ]; then
  "$XDC_BIN" --datadir "$DATA_DIR" init "$GENESIS" 2>&1 | tee "$DATA_DIR/init.log"
  touch "$INIT_MARKER"
fi

args=(
  --datadir "$DATA_DIR"
  --networkid "${NETWORK_ID:-102}"
  --port "${PORT:-30303}"
  --syncmode "${SYNC_MODE:-full}"
  --gcmode "${GC_MODE:-full}"
  --verbosity "${LOG_LEVEL:-3}"
)

if [ "${ENABLE_RPC:-false}" = "true" ]; then
  args+=(
    --http
    --http-addr "${RPC_ADDR:-127.0.0.1}"
    --http-port "${RPCPORT:-8545}"
    --http-corsdomain "${ALLOWED_ORIGINS:-localhost}"
    --http-vhosts "${RPC_VHOSTS:-localhost}"
    --http-api "${RPC_API:-db,eth,net,txpool,web3,XDPoS}"
  )
else
  args+=(--http=false)
fi

if [ "${ENABLE_WS:-false}" = "true" ]; then
  args+=(
    --ws
    --ws-addr "${WS_ADDR:-127.0.0.1}"
    --ws-port "${WSPORT:-8555}"
    --ws-origins "${ALLOWED_ORIGINS:-localhost}"
    --ws-api "${RPC_API:-db,eth,net,txpool,web3,XDPoS}"
  )
else
  args+=(--ws=false)
fi

args+=(
  --unlock "$wallet" --password "$PWD_FILE" --mine
  --miner-etherbase "$wallet"
  --miner-gasprice "${GASPRICE:-1}"
  --miner-gaslimit "${GASLIMIT:-420000000}"
)

if [ -n "${BOOTNODES:-}" ]; then
  args+=(--bootnodes "$BOOTNODES")
fi
if [ -n "${EXTIP:-}" ]; then
  args+=(--nat "extip:$EXTIP")
fi
if [ -n "${STATS_SERVICE_ADDRESS:-}" ]; then
  name="$wallet"
  if [ -n "${INSTANCE_NAME:-}" ]; then
    name="$INSTANCE_NAME-$wallet"
  fi
  args+=(--ethstats "$name:${STATS_SECRET:-subnet-stats-server}@$STATS_SERVICE_ADDRESS")
fi

echo "Starting subnet node $wallet"
# exec, so XDC receives the container's stop signal and shuts down cleanly,
# writing its state; behind a pipe the signal would reach this shell instead
# and the node would be killed, losing the state of its recent blocks.
exec "$XDC_BIN" "${args[@]}" > >(tee -a "$DATA_DIR/xdc.log") 2>&1
