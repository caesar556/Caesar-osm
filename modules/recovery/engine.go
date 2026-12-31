package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"caesar-osm/modules/toolmanager"
)

// ActionKind is the structured, vetted recovery action to attempt.
type ActionKind string

const (
	ActionNone           ActionKind = "NONE"
	ActionInstallTool    ActionKind = "INSTALL_TOOL"
	ActionCorrectUsage   ActionKind = "CORRECT_USAGE"
	ActionRetryTransient ActionKind = "RETRY_TRANSIENT"
	ActionResearchOnly   ActionKind = "RESEARCH_ONLY"
)

// Action is a proposed, bounded fix. It never contains arbitrary shell text.
type Action struct {
	Kind      ActionKind `json:"kind"`
	Tool      string     `json:"tool,omitempty"`
	Command   string     `json:"command,omitempty"`
	Reason    string     `json:"reason"`
	Safe      bool       `json:"safe"`
	FromWeb   bool       `json:"from_web,omitempty"`
	Research  ResearchResult `json:"research,omitempty"`
}

// Attempt records one recovery step, preserving the original failure.
type Attempt struct {
	Failure   Failure        `json:"failure"`
	Action    Action         `json:"action"`
	Research  ResearchResult `json:"research"`
	RetryOut  string         `json:"retry_output,omitempty"`
	RetryExit int            `json:"retry_exit,omitempty"`
	Succeeded bool           `json:"succeeded"`
	Error     string         `json:"error,omitempty"`
	At        time.Time      `json:"at"`
}

// Result preserves the full recovery history, including the original failure.
type Result struct {
	Original Failure   `json:"original"`
	Attempts []Attempt `json:"attempts"`
	Recovered bool     `json:"recovered"`
	Reason    string    `json:"reason"`
}

// Executor runs a vetted retry command (wired to OSM's jailed os_exec path).
type Executor interface {
	Run(ctx context.Context, argv []string) (stdout, stderr string, exitCode int, err error)
}

// Config bounds recovery.
type Config struct {
	MaxRetries  int
	Researcher  *Researcher
	Manager     *toolmanager.Manager
	Executor    Executor
	Approver    toolmanager.Approver
	WebEnabled  bool
}

// Engine selects, validates, applies, and records recovery attempts.
type Engine struct {
	cfg    Config
	mu     sync.Mutex
	seen   map[string]int   // digest -> attempts, to prevent identical retries
	stopped map[string]bool // digest -> stop retrying this exact failure
}

// NewEngine creates a bounded recovery engine.
func NewEngine(cfg Config) *Engine {
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 2
	}
	return &Engine{cfg: cfg, seen: map[string]int{}, stopped: map[string]bool{}}
}

// ResearchForTechnique exposes structured challenge-technique research through
// the engine. Results are hypotheses for understanding/reproduction, never
// evidence of a solved challenge.
func (e *Engine) ResearchForTechnique(ctx context.Context, technique, hint string) ResearchResult {
	if e.cfg.WebEnabled && e.cfg.Researcher != nil {
		return e.cfg.Researcher.ForTechnique(ctx, technique, hint)
	}
	return ResearchResult{Available: false, Warning: "web research unavailable or disabled", RetrievedAt: time.Now().UTC()}
}

// Digest returns a normalized key for avoiding identical failed attempts.
func Digest(f Failure) string {
	key := strings.ToLower(strings.TrimSpace(f.Tool + "|" + f.Command + "|" + f.Combined()))
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

// Select chooses a safe recovery action for f using deterministic classification
// plus optional structured web research. Web results never become proof.
func (e *Engine) Select(ctx context.Context, f Failure) Action {
	if f.Category == "" {
		f.Category = Classify(f)
	}
	var res ResearchResult
	if e.cfg.WebEnabled && e.cfg.Researcher != nil {
		res = e.cfg.Researcher.ForFailure(ctx, f)
	}
	act := Action{Reason: "deterministic classification: " + string(f.Category), Research: res, FromWeb: false}
	switch f.Category {
	case CategoryMissingDependency:
		name := missingToolName(f)
		if name == "" {
			act.Kind = ActionResearchOnly
			act.Safe = false
			act.Reason = "could not identify a single missing tool from the error"
			return act
		}
		act.Kind = ActionInstallTool
		act.Tool = name
		act.Safe = e.cfg.Manager != nil
		act.Reason = "missing dependency " + name + "; use Tool Manager allowlisted install"
		if res.ProposedFix != "" {
			act.FromWeb = true
		}
	case CategoryIncorrectUsage:
		act.Kind = ActionCorrectUsage
		act.Safe = false // requires model to construct a corrected command; no guessing
		act.Reason = "incorrect command usage; consult official docs before retrying with corrected flags"
	case CategoryVersionIncompatibility:
		act.Kind = ActionInstallTool
		act.Tool = strings.ToLower(strings.TrimSpace(f.Tool))
		act.Safe = act.Tool != "" && e.cfg.Manager != nil
		act.Reason = "version incompatibility; upgrade via Tool Manager"
	case CategoryNetworkAPIFailure, CategoryUnsupportedFormat, CategoryAnalysisLimitation, CategoryUnknown:
		act.Kind = ActionResearchOnly
		act.Safe = false
		if res.Available && res.ProposedFix != "" {
			act.Reason = "research proposed: " + res.ProposedFix
		} else {
			act.Reason = "no safe automated fix; escalate to the agent with research context"
		}
	}
	return act
}

// Recover executes a bounded recovery workflow for f, preserving original
// failure and every attempted step. It never claims a CTF solve or feeds the
// Evidence Gate.
func (e *Engine) Recover(ctx context.Context, f Failure) Result {
	if f.Category == "" {
		f.Category = Classify(f)
	}
	if f.Occurred.IsZero() {
		f.Occurred = time.Now().UTC()
	}
	res := Result{Original: f}
	digest := Digest(f)

	e.mu.Lock()
	prior := e.seen[digest]
	stopped := e.stopped[digest]
	e.mu.Unlock()
	if stopped {
		res.Reason = "identical failure already blocked from further retries"
		return res
	}
	if prior >= e.cfg.MaxRetries {
		res.Reason = fmt.Sprintf("retry limit (%d) reached for identical failure", e.cfg.MaxRetries)
		return res
	}

	for i := 0; i < e.cfg.MaxRetries-prior; i++ {
		if ctx.Err() != nil {
			res.Reason = ctx.Err().Error()
			break
		}
		attempt, reason := e.attempt(ctx, f)
		res.Attempts = append(res.Attempts, attempt)
		e.mu.Lock()
		e.seen[digest]++
		e.mu.Unlock()
		if attempt.Succeeded {
			res.Recovered = true
			res.Reason = "recovery succeeded via " + string(attempt.Action.Kind)
			return res
		}
		if reason != "" {
			res.Reason = reason
			e.mu.Lock()
			e.stopped[digest] = true
			e.mu.Unlock()
			break
		}
	}
	if res.Reason == "" {
		res.Reason = fmt.Sprintf("recovery exhausted after %d attempt(s)", len(res.Attempts))
	}
	return res
}

// attempt performs one bounded recovery step. A non-empty stop reason means no
// further identical attempts should be made.
func (e *Engine) attempt(ctx context.Context, f Failure) (Attempt, string) {
	act := e.Select(ctx, f)
	attempt := Attempt{Failure: f, Action: act, Research: act.Research, At: time.Now().UTC()}
	if !e.validate(act) {
		attempt.Error = act.Reason
		return attempt, "no safe automated fix available: " + act.Reason
	}

	if act.Kind == ActionInstallTool {
		st := e.cfg.Manager.Ensure(ctx, act.Tool)
		if st.State != toolmanager.StateInstalled && st.State != toolmanager.StateAvailable {
			attempt.Error = st.Reason
			return attempt, "tool installation failed/blocked: " + st.Reason
		}
		if e.cfg.Executor == nil || strings.TrimSpace(f.Command) == "" {
			attempt.Succeeded = true
			attempt.RetryOut = "tool " + act.Tool + " is now " + string(st.State)
			return attempt, ""
		}
		argv := splitArgs(f.Command)
		if !safeRetryArgv(argv) {
			attempt.Error = "refused unsafe retry command"
			return attempt, "refused unsafe retry command"
		}
		out, errOut, code, err := e.cfg.Executor.Run(ctx, argv)
		attempt.RetryOut = strings.TrimSpace(out + "\n" + errOut)
		attempt.RetryExit = code
		attempt.Succeeded = err == nil && code == 0
		if err != nil {
			attempt.Error = err.Error()
		}
		return attempt, ""
	}

	if act.Kind == ActionRetryTransient {
		argv := splitArgs(f.Command)
		if !safeRetryArgv(argv) || e.cfg.Executor == nil {
			attempt.Error = "unsafe or unavailable retry command"
			return attempt, "unsafe or unavailable retry command"
		}
		out, errOut, code, err := e.cfg.Executor.Run(ctx, argv)
		attempt.RetryOut = strings.TrimSpace(out + "\n" + errOut)
		attempt.RetryExit = code
		attempt.Succeeded = err == nil && code == 0
		if err != nil {
			attempt.Error = err.Error()
		}
		return attempt, ""
	}

	attempt.Error = "research/analysis only; no command applied"
	return attempt, attempt.Error
}

func (e *Engine) validate(act Action) bool {
	if !act.Safe {
		return false
	}
	switch act.Kind {
	case ActionInstallTool:
		return e.cfg.Manager != nil && act.Tool != "" &&
			toolmanager.SafeExecArgv([]string{act.Tool})
	case ActionRetryTransient, ActionCorrectUsage:
		return e.cfg.Executor != nil && safeRetryArgv(splitArgs(act.Command))
	default:
		return false
	}
}

func safeRetryArgv(argv []string) bool {
	if !toolmanager.SafeExecArgv(argv) {
		return false
	}
	for _, a := range argv {
		if strings.ContainsAny(a, "|;&`><\n\r$") {
			return false
		}
	}
	return true
}

func splitArgs(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	started := false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			started = true
		case r == '\'' || r == '"':
			quote = r
			started = true
		case r == ' ' || r == '\t':
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
			started = true
		}
	}
	if started {
		out = append(out, cur.String())
	}
	return out
}

var (
	notFoundBinRE = regexp.MustCompile(`(?i)(?:bash|sh):\s*(?:line \d+:\s*)?([a-z0-9._+-]+):\s*command not found`)
	missingPyRE   = regexp.MustCompile(`(?i)(?:ModuleNotFoundError: No module named '([a-z0-9_]+)'|No module named ([a-z0-9_]+))`)
)

func missingToolName(f Failure) string {
	text := f.Combined()
	if m := notFoundBinRE.FindStringSubmatch(text); m != nil {
		return strings.ToLower(m[1])
	}
	if m := missingPyRE.FindStringSubmatch(text); m != nil {
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if name != "" {
			return strings.ToLower(name)
		}
	}
	return strings.ToLower(strings.TrimSpace(f.Tool))
}
