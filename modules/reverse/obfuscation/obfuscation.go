// Package obfuscation detects obfuscation/packing indicators and records
// deobfuscation transforms with SHA-256 provenance hashes.
package obfuscation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// Indicator describes a detected obfuscation or anti-analysis signal.
type Indicator struct {
	Kind       string  `json:"kind"`
	Detail     string  `json:"detail"`
	Confidence float64 `json:"confidence"`
	Source     string  `json:"source"`
}

// Transform records one deobfuscation step linking input and output hashes.
type Transform struct {
	ID           string    `json:"id"`
	ParentSHA256 string    `json:"parent_sha256"`
	OutputSHA256 string    `json:"output_sha256"`
	Technique    string    `json:"technique"`
	Tool         string    `json:"tool,omitempty"`
	AppliedAt    time.Time `json:"applied_at"`
	Notes        string    `json:"notes,omitempty"`
}

// AnalyzeBytes inspects raw artifact bytes for common obfuscation and
// anti-debugging indicators.
func AnalyzeBytes(data []byte) []Indicator {
	sigs := []struct {
		needle []byte
		kind   string
		detail string
		conf   float64
	}{
		{[]byte("UPX!"), "packer-signature", "UPX packer magic detected", 0.95},
		{[]byte("ConfuserEx"), "dotnet-obfuscator", "ConfuserEx marker detected", 0.9},
		{[]byte("Obfuscar"), "dotnet-obfuscator", "Obfuscar marker detected", 0.85},
		{[]byte("VMProtect"), "virtualizer-packer", "VMProtect signature detected", 0.85},
		{[]byte("Themida"), "virtualizer-packer", "Themida signature detected", 0.85},
		{[]byte("ptrace"), "anti-debug", "ptrace symbol/string present", 0.45},
		{[]byte("IsDebuggerPresent"), "anti-debug", "IsDebuggerPresent API reference", 0.7},
		{[]byte("CheckRemoteDebuggerPresent"), "anti-debug", "CheckRemoteDebuggerPresent API reference", 0.75},
	}
	var out []Indicator
	for _, s := range sigs {
		if bytes.Contains(data, s.needle) {
			out = append(out, Indicator{
				Kind:       s.kind,
				Detail:     s.detail,
				Confidence: s.conf,
				Source:     "obfuscation.AnalyzeBytes",
			})
		}
	}
	return out
}

// NewTransform constructs a provenance-linked Transform from raw input/output bytes.
func NewTransform(index int, input, output []byte, technique, tool, notes string) Transform {
	inSum := sha256.Sum256(input)
	outSum := sha256.Sum256(output)
	return Transform{
		ID:           fmt.Sprintf("deobf-%d", index),
		ParentSHA256: hex.EncodeToString(inSum[:]),
		OutputSHA256: hex.EncodeToString(outSum[:]),
		Technique:    technique,
		Tool:         tool,
		AppliedAt:    time.Now().UTC(),
		Notes:        notes,
	}
}
