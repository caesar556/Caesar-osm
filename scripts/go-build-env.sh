# Source this file before invoking Go commands from the project scripts.
# A private transient cache avoids exhausting small per-user disk quotas with
# Go's default, persistent build cache. Honor caller-provided Go paths.
if [ -z "${GOCACHE:-}" ]; then
  if [ -d /dev/shm ] && [ -w /dev/shm ]; then
    OSM_GO_TRANSIENT_DIR="$(mktemp -d /dev/shm/caesar-osm-go.XXXXXX)"
  else
    OSM_GO_TRANSIENT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/caesar-osm-go.XXXXXX")"
  fi
  export GOCACHE="$OSM_GO_TRANSIENT_DIR/cache"
  if [ -z "${GOTMPDIR:-}" ]; then
    export GOTMPDIR="$OSM_GO_TRANSIENT_DIR/tmp"
  fi
  mkdir -p "$GOCACHE" "$GOTMPDIR"
  trap 'rm -rf "$OSM_GO_TRANSIENT_DIR"' EXIT
fi
