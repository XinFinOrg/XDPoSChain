#!/bin/sh
set -eu
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
curl -fsS -o "$tmpdir/v4" https://raw.githubusercontent.com/pradt2/always-online-stun/refs/heads/master/valid_ipv4s.txt
curl -fsS -o "$tmpdir/v6" https://raw.githubusercontent.com/pradt2/always-online-stun/refs/heads/master/valid_ipv6s.txt
sort -u "$tmpdir/v4" > "$tmpdir/list"
sort -u "$tmpdir/v6" >> "$tmpdir/list"
mv "$tmpdir/list" "$(dirname "$0")/stun-list.txt"
