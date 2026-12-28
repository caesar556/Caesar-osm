# Source this file before invoking Go commands from the project scripts.
# Keep Go's build cache, compiler workspace, and cgo's own temporary files in
# transient storage. In particular, cgo uses TMPDIR rather than GOTMPDIR for
# some generated files. Honor any paths the caller already supplied.
if [ -z "${GOCACHE:-}" ] || [ -z "${GOTMPDIR:-}" ] || [ -z "${TMPDIR:-}" ]; then
  if [ -d /dev/shm ] && [ -w /dev/shm ]; then
    OSM_GO_TRANSIENT_DIR="$(mktemp -d /dev/shm/caesar-osm-go.XXXXXX)"
  else
    OSM_GO_TRANSIENT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/caesar-osm-go.XXXXXX")"
  fi
fi

if [ -z "${GOCACHE:-}" ]; then
  export GOCACHE="$OSM_GO_TRANSIENT_DIR/cache"
fi
if [ -z "${GOTMPDIR:-}" ]; then
  export GOTMPDIR="$OSM_GO_TRANSIENT_DIR/tmp"
fi
if [ -z "${TMPDIR:-}" ]; then
  export TMPDIR="$GOTMPDIR"
fi

mkdir -p "$GOCACHE" "$GOTMPDIR" "$TMPDIR"

if [ -n "${OSM_GO_TRANSIENT_DIR:-}" ]; then
  trap 'rm -rf "$OSM_GO_TRANSIENT_DIR"' EXIT
fi
