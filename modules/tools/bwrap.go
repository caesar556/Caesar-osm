package tools

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const osmBwrapPath = "/usr/local/libexec/osm-bwrap/bwrap"

// bwrapBinary prefers the host's OSM-specific AppArmor launcher when present.
// OSM_BWRAP can select another administrator-installed launcher explicitly.
func bwrapBinary() (string, error) {
	if configured := strings.TrimSpace(os.Getenv("OSM_BWRAP")); configured != "" {
		if executable(configured) {
			return configured, nil
		}
		return "", fmt.Errorf("OSM_BWRAP %q is not an executable file", configured)
	}
	if executable(osmBwrapPath) {
		return osmBwrapPath, nil
	}
	path, err := exec.LookPath("bwrap")
	if err != nil {
		return "", fmt.Errorf("bubblewrap not found (install bubblewrap or set OSM_BWRAP)")
	}
	return path, nil
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}
