#!/usr/bin/env bash
set -euo pipefail
DNS_HOST="${1:-127.0.0.1}"
DNS_PORT="${2:-53}"
TOP_N="${3:-15000}"
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT
curl -fsSL "https://tranco-list.eu/top-1m.csv.zip" -o "$TMP_DIR/tranco.zip"
unzip -p "$TMP_DIR/tranco.zip" | head -n "$((TOP_N + 1))" | cut -d',' -f2 | tr -d '\r' > "$TMP_DIR/domains.txt"
xargs -P 15 -n 1 -I {} dig @"$DNS_HOST" -p "$DNS_PORT" {} A +tries=1 +time=2 +noall >/dev/null 2>&1 < "$TMP_DIR/domains.txt" || true
