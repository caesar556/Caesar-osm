#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

source "$ROOT_DIR/scripts/go-build-env.sh"

info()  { printf '[setup] %s\n' "$*"; }
warn()  { printf '[setup] WARNING: %s\n' "$*" >&2; }
fail()  { printf '[setup] ERROR: %s\n' "$*" >&2; exit 1; }

# 1. Check Go installation and minimum version (1.22+)
command -v go >/dev/null 2>&1 || fail "Go is not installed or not in PATH."
GO_RAW="$(go version | awk '{print $3}')"
GO_VER="${GO_RAW#go}"
GO_MAJOR="$(printf '%s' "$GO_VER" | cut -d. -f1)"
GO_MINOR="$(printf '%s' "$GO_VER" | cut -d. -f2 | sed 's/[^0-9].*//')"
if [ -z "$GO_MAJOR" ] || [ -z "$GO_MINOR" ] || [ "$GO_MAJOR" -lt 1 ] || { [ "$GO_MAJOR" -eq 1 ] && [ "$GO_MINOR" -lt 22 ]; }; then
  fail "Go 1.22+ is required (found: $GO_RAW)."
fi
info "Go version: $GO_RAW"

# 2. Check project structure
for required in "go.mod" "cmd/osm/main.go" "modules/loop/loop.go" "modules/config/config.go"; do
  [ -f "$required" ] || fail "Missing required project file: $required"
done
info "Project structure verified."

# 3. Check optional sandbox/tooling environment
if [ -n "${OSM_BWRAP:-}" ]; then
  info "Bubblewrap launcher: $OSM_BWRAP (OSM_BWRAP)"
elif [ -x "/usr/local/libexec/osm-bwrap/bwrap" ]; then
  info "Bubblewrap launcher: /usr/local/libexec/osm-bwrap/bwrap (OSM AppArmor profile)"
elif command -v bwrap >/dev/null 2>&1; then
  info "Bubblewrap launcher: $(command -v bwrap)"
else
  fail "bubblewrap not found; install it or set OSM_BWRAP to the OSM-specific launcher."
fi

missing_net=()
for tool in slirp4netns nft ip; do
  if ! PATH="$PATH:/usr/sbin:/sbin" command -v "$tool" >/dev/null 2>&1; then
    missing_net+=("$tool")
  fi
done
if [ "${#missing_net[@]}" -gt 0 ]; then
  warn "network jail dependencies missing: ${missing_net[*]}. Install slirp4netns, nftables, and iproute2 with your package manager, then rerun ./setup.sh. Network-capable tools fail closed until these are available."
else
  info "Network jail: slirp4netns, nftables, and iproute2 are installed."
fi

info "Checking the complete scoped network jail (namespace, slirp4netns, and nftables)..."
if net_check="$(go run ./cmd/osm -check-network-sandbox 2>&1)"; then
  info "$net_check"
else
  fail "Scoped network jail is unavailable: $net_check. Fix the reported dependency or OSM-specific Bubblewrap/AppArmor permission, then rerun ./setup.sh. No host-network fallback is available."
fi

if [ -n "${OSM_API_KEY:-}" ]; then
  info "Environment: OSM_API_KEY is set."
else
  info "Environment: OSM_API_KEY is not set (local llama-server or configured env var will be used)."
fi

# 4. Verify Go module dependencies (non-destructive)
info "Verifying Go module dependencies..."
go mod verify >/dev/null 2>&1 || warn "go mod verify reported uncached/unverified modules; run 'go mod download' if offline."

# 5. Initialize default ~/.osm/config.json safely (non-destructive)
info "Initializing OSM configuration if missing..."
go run ./cmd/osm -init-config

info "Setup complete. Run ./build.sh to compile the osm binary."
