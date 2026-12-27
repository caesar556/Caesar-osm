#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

source "$ROOT_DIR/scripts/go-build-env.sh"

OUT_DIR="${OSM_BIN_DIR:-$ROOT_DIR/bin}"
OUT_BIN="$OUT_DIR/osm"

mkdir -p "$OUT_DIR"

printf '[build] Formatting check and building ./cmd/osm -> %s\n' "$OUT_BIN"
go build -buildvcs=false -o "$OUT_BIN" ./cmd/osm

printf '[build] Built %s (%s)\n' "$OUT_BIN" "$("$OUT_BIN" -version)"
