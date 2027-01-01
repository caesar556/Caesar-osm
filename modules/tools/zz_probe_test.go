package tools

import (
	"context"
	"fmt"
	"testing"

	"caesar-osm/modules/osexec"
)

func TestProbeInstallerJailNuget(t *testing.T) {
	workDir := t.TempDir()
	tl := &Tools{
		Box: Box{
			Dir:  workDir,
			Home: workDir,
		},
		Extra: &Extra{RunDir: t.TempDir()},
	}
	_, err := tl.EnableOSEngine()
	if err != nil {
		t.Fatal(err)
	}
	res := tl.ExecuteInstaller(context.Background(), "curl -I --max-time 10 https://api.nuget.org/v3/index.json", osexec.ExecRequest{Command: "curl", Args: []string{"-I", "--max-time", "10", "https://api.nuget.org/v3/index.json"}})
	fmt.Printf("EXIT=%d BLOCKED=%q OUT=%s\n", res.Exit, res.Blocked, res.Out)
}
