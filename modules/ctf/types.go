// Package ctf implements the CTF Orchestration Engine behind runtime.Engine.
// It profiles challenges using modules/reverse/profiler (with no hardcoded
// challenge-name regexes) and routes work through multi-engine task graphs.
package ctf

import "caesar-osm/modules/reverse/profiler"

// ChallengeKind classifies a CTF challenge by observed technical artifacts.
type ChallengeKind string

const (
	KindUnknown    ChallengeKind = "unknown"
	KindCrackme    ChallengeKind = "crackme"
	KindPwn        ChallengeKind = "pwn"
	KindWeb        ChallengeKind = "web"
	KindDotNetJava ChallengeKind = "dotnet_java"
	KindMultiStage ChallengeKind = "multi_stage"
)

// ChallengeInput describes the target artifacts and metadata for classification.
type ChallengeInput struct {
	TargetPath string   `json:"target_path,omitempty"`
	TargetURL  string   `json:"target_url,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Notes      string   `json:"notes,omitempty"`
}

// ChallengeProfile captures the deterministic classification result.
type ChallengeProfile struct {
	Kind        ChallengeKind     `json:"kind"`
	FileProfile *profiler.Profile `json:"file_profile,omitempty"`
	Engines     []string          `json:"engines"`
	Rationale   string            `json:"rationale"`
}

// FlagVerification records the outcome of independently checking a flag.
type FlagVerification struct {
	Flag     string `json:"flag"`
	Verified bool   `json:"verified"`
	Reason   string `json:"reason"`
	Source   string `json:"source,omitempty"`
}
