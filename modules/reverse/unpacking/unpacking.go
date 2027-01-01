// Package unpacking tracks packed binary layers, dumped artifacts, and
// transformation steps with SHA-256 provenance chains.
package unpacking

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"caesar-osm/modules/runtime"
)

// Layer represents one unpacking or dumping step in a provenance chain.
type Layer struct {
	ID           string    `json:"id"`
	Index        int       `json:"index"`
	ParentID     string    `json:"parent_id,omitempty"`
	InputPath    string    `json:"input_path"`
	InputSHA256  string    `json:"input_sha256"`
	OutputPath   string    `json:"output_path,omitempty"`
	OutputSHA256 string    `json:"output_sha256,omitempty"`
	Method       string    `json:"method"`
	Tool         string    `json:"tool,omitempty"`
	Packer       string    `json:"packer,omitempty"`
	Notes        string    `json:"notes,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// Chain stores an ordered sequence of unpacking layers for one artifact.
type Chain struct {
	Layers []Layer `json:"layers,omitempty"`
}

// Add appends a new provenance-linked layer to the chain.
func (c *Chain) Add(inputPath string, inputBytes []byte, outputPath string, outputBytes []byte, method, tool, packer, notes string) Layer {
	inSum := sha256.Sum256(inputBytes)
	outSum := sha256.Sum256(outputBytes)
	var parentID string
	if n := len(c.Layers); n > 0 {
		parentID = c.Layers[n-1].ID
	}
	l := Layer{
		ID:           fmt.Sprintf("unpack-%d", len(c.Layers)+1),
		Index:        len(c.Layers),
		ParentID:     parentID,
		InputPath:    inputPath,
		InputSHA256:  hex.EncodeToString(inSum[:]),
		OutputPath:   outputPath,
		OutputSHA256: hex.EncodeToString(outSum[:]),
		Method:       method,
		Tool:         tool,
		Packer:       packer,
		Notes:        notes,
		CreatedAt:    time.Now().UTC(),
	}
	c.Layers = append(c.Layers, l)
	return l
}

// VerifyIntegrity ensures every consecutive layer's InputSHA256 matches the
// previous layer's OutputSHA256 and ParentID.
func (c *Chain) VerifyIntegrity() error {
	for i := 1; i < len(c.Layers); i++ {
		prev := c.Layers[i-1]
		cur := c.Layers[i]
		if cur.ParentID != prev.ID {
			return fmt.Errorf("unpacking: layer %d parent_id %q != %q", i, cur.ParentID, prev.ID)
		}
		if cur.InputSHA256 != prev.OutputSHA256 {
			return fmt.Errorf("unpacking: layer %d input hash mismatch with previous output", i)
		}
	}
	return nil
}

// UnpackUPX resolves the "upx-unpacking" capability via rt and attempts to unpack
// inputPath to outputPath using upx -d, recording a provenance layer on success.
func (c *Chain) UnpackUPX(ctx context.Context, rt runtime.Runtime, inputPath, outputPath, taskID string) (Layer, string, error) {
	if rt == nil {
		return Layer{}, "unpacking: runtime is required", fmt.Errorf("unpacking: runtime is required")
	}
	h, err := rt.ResolveTool(ctx, "upx-unpacking")
	if err != nil || !h.Available {
		reason := "capability \"upx-unpacking\" unavailable"
		if h.Reason != "" {
			reason += ": " + h.Reason
		}
		return Layer{}, reason, nil
	}
	if !strings.EqualFold(h.Name, "upx") {
		return Layer{}, fmt.Sprintf("expected upx for upx-unpacking, got %q", h.Name), nil
	}
	inBytes, err := os.ReadFile(inputPath)
	if err != nil {
		return Layer{}, "", fmt.Errorf("unpacking: read input: %w", err)
	}
	execRes, err := rt.Exec(ctx, runtime.ExecRequest{
		TaskID:  taskID,
		Tool:    h.Name,
		Target:  inputPath,
		Command: h.Name,
		Args:    []string{"-d", "-o", outputPath, inputPath},
	})
	if err != nil || !execRes.Ran || execRes.ExitCode != 0 {
		msg := execRes.Blocked
		if msg == "" {
			msg = fmt.Sprintf("%s exited with code %d", h.Name, execRes.ExitCode)
		}
		return Layer{}, msg, err
	}
	outBytes, err := os.ReadFile(outputPath)
	if err != nil {
		return Layer{}, "", fmt.Errorf("unpacking: read output: %w", err)
	}
	layer := c.Add(inputPath, inBytes, outputPath, outBytes, "upx_decompress", h.Name, "UPX", "unpacked via Runtime")
	return layer, "", nil
}
