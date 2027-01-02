// Package intent classifies natural-language input for OSM's conversational
// router. It is deterministic and provider-independent: it never generates
// responses or executes tools. Its job is to decide which conversation surface
// should handle a message and to surface explicit user constraints so that the
// model layer can honor them consistently across providers.
package intent

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Kind is the routing decision for one user message.
type Kind string

const (
	KindCommand         Kind = "command"          // slash or !shell input, handled by CLI
	KindGreeting        Kind = "greeting"         // short social opener
	KindGoodbye         Kind = "goodbye"          // short social farewell
	KindSmalltalk       Kind = "smalltalk"        // acknowledgements, thanks, short banter
	KindQuestion        Kind = "question"         // informational/security question, no target action
	KindInvestigation   Kind = "investigation"    // explicit or implied active investigation
	KindCTF             Kind = "ctf"              // local/offline CTF challenge to solve autonomously
	KindContinue        Kind = "continue"         // continue existing investigation
	KindStop            Kind = "stop"             // stop/pause active work
	KindStatus          Kind = "status"           // progress/status query
	KindExplainFindings Kind = "explain_findings" // explain results from current or prior session
	KindReport          Kind = "report"           // produce structured report
	KindChangeTask      Kind = "change_task"      // replace current objective
	KindClarification   Kind = "clarification"    // empty or missing essential information
)

// Context is the conversation and investigation state relevant to routing.
type Context struct {
	ActiveSession bool
	Running       bool
	PendingScope  bool
	HasFindings   bool
	LastTarget    string
}

// Constraints captures explicit restrictions stated by the user.
type Constraints struct {
	NoTools  bool // user forbade tool/command execution for this turn
	ReadOnly bool // user asked for observation/analysis only, no active testing
}

// Result is the outcome of classifying one message.
type Result struct {
	Kind               Kind
	Confidence         float64
	Constraints        Constraints
	NeedsClarification bool
	Supersedes         bool // replace the active task instead of appending to it
	Reason             string
}

// TargetExtractor supplies target parsing without creating a package cycle.
// cmd/osm injects ExtractTargetsFromPrompt; when unset, no targets are parsed.
var TargetExtractor func(string) (string, []string)

var (
	exitRE = regexp.MustCompile(`(?i)^(?:exit|quit)$`)

	stopExactRE  = regexp.MustCompile(`(?i)^(?:please\s+)?(?:stop|pause|cancel|abort|halt|kill|terminate|stand\s+down|never\s?mind|forget\s+it)(?:\s+(?:the\s+)?(?:investigation|scan|scanning|task|run|attack|operation|job|work|testing|everything))?(?:\s+(?:now|please|already))?[.!?]*$`)
	stopActionRE = regexp.MustCompile(`(?i)\b(?:stop|cancel|abort|pause|halt|terminate|kill)\b[^.!?\n]{0,40}\b(?:investigation|scan|scanning|task|attack|operation|job|run|testing|what\s+you'?re\s+doing)\b`)

	statusRE = regexp.MustCompile(`(?i)^(?:please\s+)?(?:status|progress|(?:show|give(?:\s+me)?|what(?:'s|\s+is)?|tell\s+me(?:\s+the)?)\s+(?:the\s+)?(?:current\s+)?(?:status|progress|state|tasks?|findings?|results?)|what\s+(?:did|have|has)\s+you\s+(?:find|found|done)|how'?s\s+(?:it\s+going|the\s+investigation\s+going)|show\s+findings?|list\s+findings?)[.!?]*$`)

	explainFindingsRE = regexp.MustCompile(`(?i)\b(?:explain|summarize|summarise|clarify|elaborate|walk\s+me\s+through|break\s+down|detail|details|tell\s+me\s+(?:about|more\s+about)|what\s+does|why\s+did|why\s+is|how\s+did)\b.*\b(?:finding|findings|result|results|verdict|verdicts|evidence|observation|observations|report|scan\s+result|you\s+found|discovered|previous|earlier|last\s+step|last\s+scan|what\s+you\s+found)\b`)

	// recapRE: retrospective questions about work already done, which belong on
	// the conversational surface even when they mention "this target".
	recapRE = regexp.MustCompile(`(?i)\b(?:recap|summary\s+of\s+(?:what\s+)?(?:you|we)\s+(?:did|have\s+done)|summar(?:ize|ise|y)\s+what\s+(?:you|we)\s+(?:did|have\s+done|found)|what\s+(?:did|have|has)\s+you\s+(?:do|done|try|tried|test|tested|check|checked|investigate|investigated)|what\s+you\s+did|walk\s+me\s+through\s+what\s+you\s+(?:did|found))\b`)

	continueRE = regexp.MustCompile(`(?i)^(?:please\s+)?(?:continue|resume|go\s+on|keep\s+going|proceed|carry\s+on|next|next\s+step|next\s+steps|keep\s+investigating|continue\s+(?:the\s+)?(?:investigation|work|scan|task)|please\s+continue)[.!?]*$`)

	// affirmativeStartRE: an explicit go-ahead for the active session, including
	// "yes start" and "ok, go ahead". Kept separate from smalltalkRE so a bare
	// "yes" stays conversational while "yes start" resumes the investigation.
	affirmativeStartRE = regexp.MustCompile(`(?i)^(?:please\s+)?(?:(?:yes|yeah|yep|sure|ok|okay|alright)\s*,?\s*)?(?:please\s+)?(?:start|begin|go\s+ahead|do\s+it|run\s+it|try\s+it|try\s+to\s+(?:exploit|scan|test|check|proceed)|proceed(?:\s+(?:with\s+)?(?:it|the\s+(?:investigation|scan|task|run|work)))?)(?:\s+(?:now|please|the\s+(?:investigation|scan|task|run|work)))*[.!?]*$`)

	reportRE = regexp.MustCompile(`(?i)^(?:please\s+)?(?:(?:generate|write|create|export|produce|make)\s+(?:me\s+)?(?:a\s+)?(?:final\s+|security\s+|investigation\s+)?(?:report|writeup|write-up|summary)|(?:report|writeup|write-up)|(?:export|show)\s+(?:the\s+)?(?:verified\s+)?findings?)[.!?]*$`)

	changePrefixRE = regexp.MustCompile(`(?i)^(?:please\s+)?(?:instead|actually|never\s?mind|forget\s+(?:that|it)|scratch\s+that|change\s+(?:task|objective|target|direction|goal)|switch\s+(?:to|target)|new\s+(?:target|objective|task|direction)|pivot(?:\s+to)?|start\s+over|restart|let'?s\s+(?:switch|pivot|change|start\s+over))(?:\s+|[.!?,;]|$)`)

	greetingRE = regexp.MustCompile(`(?i)^(?:please\s+)?(?:hi|hello|hey|yo|sup|howdy|hola|salam|assalamu.?alaikum|good\s+(?:morning|afternoon|evening|day)|how\s+(?:are\s+you|r\s+u|is\s+it\s+going|are\s+you\s+doing|you\s+doing)|what'?s\s+up|whats\s+up|greetings)(?:[\s,!?.:;\-]*|(?:\s*(?:,|\s)+(?:osm|caesar|there|bilal|buddy|ai|assistant|team|folks))+[\s,!?.:;\-]*)$`)

	goodbyeRE = regexp.MustCompile(`(?i)^(?:bye|goodbye|bye\s+bye|see\s+you(?:\s+(?:later|soon))?|see\s+ya|later|take\s+care|cya|good\s+night|night|farewell|catch\s+you\s+later|talk\s+later|till\s+next\s+time|that'?s\s+all(?:\s+for\s+now)?)[.!?\s,~]*$`)

	smalltalkRE = regexp.MustCompile(`(?i)^(?:thanks|thank\s+you|thx|ty|cheers|ok|okay|alright|cool|nice|great|awesome|sounds\s+good|got\s+it|understood|no\s+problem|you'?re\s+welcome|sorry|my\s+bad|np|yep|yeah|yes|sure)[.!?\s,~]*$`)

	noToolPhrases = []string{
		"no tools", "without tools", "without any tools", "tool-free",
		"without running", "without executing", "without calling", "without touching",
		"do not run", "don't run", "dont run", "do not execute", "don't execute", "dont execute",
		"do not call", "don't call", "dont call", "do not use any tool", "don't use any tool",
		"do not use tools", "don't use tools", "do not invoke", "don't invoke",
		"do not scan", "don't scan", "dont scan", "no scanning", "no scan",
		"do not attack", "don't attack", "do not exploit", "don't exploit",
		"do not touch", "don't touch", "do not probe", "don't probe",
		"do not perform", "don't perform", "no active testing", "no active scan",
		"explain only", "explanation only", "just explain", "answer only",
		"theoretical only", "theory only", "no execution", "read-only explanation",
		"do not start an investigation", "don't start an investigation",
	}

	readOnlyPhrases = []string{
		"read-only", "read only", "look only", "observation only",
		"without making changes", "without modifying", "don't modify", "do not modify",
		"passive only", "no exploitation", "no exploit",
	}

	// Note: a bare "target" is deliberately not an action verb. Conversational
	// recaps and status questions routinely say "this target"; only an explicit
	// investigative verb should route those to StartInvestigation.
	actionRE = regexp.MustCompile(`(?i)\b(?:investigate|scan|enumerate|probe|test|check|exploit|attack|fuzz|crawl|map|brute\s*force|bruteforce|assess|pentest|pen\s*test|pwn|compromise|breach|solve|crack|decompile|disassemble|reverse\s*engineer|unpack|extract\s+(?:the\s+)?flag|run\s+(?:nmap|nuclei|masscan|sqlmap|nikto|ffuf|gobuster|curl|msfconsole)|find\s+(?:vulnerabilities|vulns|bugs|open\s+ports|subdomains|endpoints|the\s+flag)|look\s+for\s+(?:vulnerabilities|vulns|bugs|the\s+flag)|discover\s+(?:hosts|ports|services|endpoints|subdomains)|analyze\s+target)\b`)

	// Local CTF / challenge solving requests: route to the /ctf workflow so
	// the autonomous investigation runs in the local file sandbox instead of
	// the conversational chat path.
	ctfRequestRE   = regexp.MustCompile(`(?i)\b(?:ctf|challenge|flag|crackme|keygen|pwnable)\b`)
	localFileRefRE = regexp.MustCompile(`(?i)(?:\.exe|\.elf|\.bin|\.apk|\.zip|\.rar|\.tar|\.gz|\.py|\.txt|/home/|/tmp/|\bpath\b|\bfolder\b|\bdirectory\b|\bin\s+this\b|\bthis\s+ctf\b)`)

	questionStartRE = regexp.MustCompile(`(?i)^(?:please\s+)?(?:what(?:'s|\s+is|\s+are|\s+does|\s+did)?|who(?:'s|\s+is)?|why(?:'s|\s+is|\s+does|\s+did)?|how(?:'s|\s+do|\s+does|\s+did|\s+can|\s+would|\s+should|\s+to)?|when|where|which|whose|is|are|do|does|did|can|could|would|should|will|tell\s+me|explain|describe|define|compare|summarize|summarise|search\s+(?:the\s+)?web|look\s+up|research|whats)\b`)

	researchQuestionRE = regexp.MustCompile(`(?i)\b(?:search|look\s+up|web\s+research|cve|advisory|advisories|documentation|docs|latest|current|version|versions|release|release\s+notes|changelog|news|difference\s+between|remediation|mitigation|patch|best\s+practices)\b`)

	defaultURLRE    = regexp.MustCompile(`https?://[^\s"'<>()]+`)
	defaultCIDRRE   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	defaultIPRE     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	defaultDomainRE = regexp.MustCompile(`\b(?:\*\.)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b`)
)

// defaultTargetExtractor mirrors cmd/osm.ExtractTargetsFromPrompt so that the
// classifier remains usable outside the CLI; cmd/osm injects its own extractor.
func defaultTargetExtractor(prompt string) (string, []string) {
	seen := map[string]bool{}
	var assets []string
	add := func(s string) {
		s = strings.Trim(s, ".,;:!?\"'()[]{}")
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		assets = append(assets, s)
	}
	for _, u := range defaultURLRE.FindAllString(prompt, -1) {
		if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" {
			add(parsed.Hostname())
		}
	}
	for _, c := range defaultCIDRRE.FindAllString(prompt, -1) {
		if _, _, err := net.ParseCIDR(c); err == nil {
			add(c)
		}
	}
	for _, ip := range defaultIPRE.FindAllString(prompt, -1) {
		if net.ParseIP(ip) != nil {
			add(ip)
		}
	}
	for _, d := range defaultDomainRE.FindAllString(prompt, -1) {
		lower := strings.ToLower(d)
		if strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".md") ||
			strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".go") ||
			strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".txt") ||
			strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".tsx") {
			continue
		}
		add(d)
	}
	return strings.Join(assets, ","), assets
}

func hasAnyPhrase(s string, phrases []string) bool {
	for _, p := range phrases {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// actionTypos maps frequent misspellings of investigative verbs to their
// canonical form. A typo like "expliot" must not silently downgrade an active
// investigation request to tool-less chat.
var actionTypos = []struct{ typo, fix string }{
	{"expliot", "exploit"}, {"exloit", "exploit"}, {"expolit", "exploit"}, {"explit", "exploit"},
	{"scna", "scan"}, {"sacn", "scan"},
	{"enumrate", "enumerate"}, {"enumerat", "enumerate"},
	{"atack", "attack"}, {"attak", "attack"},
	{"brutforce", "bruteforce"}, {"brute_force", "bruteforce"},
	{"proeb", "probe"}, {"prbe", "probe"},
	{"crwal", "crawl"}, {"fuz", "fuzz"},
}

var actionTypoREs = func() []struct {
	re  *regexp.Regexp
	fix string
} {
	out := make([]struct {
		re  *regexp.Regexp
		fix string
	}, 0, len(actionTypos))
	for _, t := range actionTypos {
		out = append(out, struct {
			re  *regexp.Regexp
			fix string
		}{regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(t.typo) + `\b`), t.fix})
	}
	return out
}()

// normalizeActionTypos repairs common action-verb typos before intent matching.
func normalizeActionTypos(s string) string {
	for _, t := range actionTypoREs {
		s = t.re.ReplaceAllString(s, t.fix)
	}
	return s
}

// LooksLikeActiveFollowUp reports whether an input reads like a go-ahead or an
// investigative instruction rather than pure conversation. It is used by the
// conversational surface to warn or resume instead of roleplaying an action
// with zero tools attached.
func LooksLikeActiveFollowUp(input string) bool {
	if hasAnyPhrase(strings.ToLower(input), noToolPhrases) {
		return false
	}
	n := normalizeActionTypos(strings.TrimSpace(input))
	return affirmativeStartRE.MatchString(n) || actionRE.MatchString(n)
}

// Classify returns the routing decision for input given the current context.
// Ordering matters: explicit constraints and lifecycle commands outrank form-based
// guesses, and a greeting can never be mistaken for an investigation request.
func Classify(input string, ctx Context) Result {
	s := strings.TrimSpace(input)
	if s == "" {
		return Result{Kind: KindClarification, Confidence: 1, NeedsClarification: true, Reason: "empty input"}
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "!") {
		return Result{Kind: KindCommand, Confidence: 1, Reason: "explicit CLI command"}
	}
	if exitRE.MatchString(s) {
		return Result{Kind: KindCommand, Confidence: 1, Reason: "explicit session exit"}
	}

	lower := strings.ToLower(s)
	effective := normalizeActionTypos(s)
	cons := Constraints{
		NoTools:  hasAnyPhrase(lower, noToolPhrases),
		ReadOnly: hasAnyPhrase(lower, readOnlyPhrases),
	}

	extractor := TargetExtractor
	if extractor == nil {
		extractor = defaultTargetExtractor
	}
	_, targets := extractor(s)

	// Explicit stop always wins, even if the sentence mentions a target,
	// unless it is phrased as a question ("how do I stop a scan?").
	if !strings.HasSuffix(s, "?") && (stopExactRE.MatchString(s) || stopActionRE.MatchString(s)) {
		return Result{Kind: KindStop, Confidence: 0.98, Constraints: cons, Reason: "explicit stop/pause request"}
	}

	// Greetings and social messages are never investigations or stop signals.
	if greetingRE.MatchString(s) {
		return Result{Kind: KindGreeting, Confidence: 0.98, Constraints: cons, Reason: "short social greeting"}
	}
	if goodbyeRE.MatchString(s) {
		return Result{Kind: KindGoodbye, Confidence: 0.97, Constraints: cons, Reason: "short social farewell"}
	}
	if smalltalkRE.MatchString(s) {
		return Result{Kind: KindSmalltalk, Confidence: 0.95, Constraints: cons, Reason: "short acknowledgement"}
	}

	if statusRE.MatchString(s) {
		return Result{Kind: KindStatus, Confidence: 0.95, Constraints: cons, Reason: "status/progress query"}
	}
	if reportRE.MatchString(s) {
		return Result{Kind: KindReport, Confidence: 0.94, Constraints: cons, Reason: "report request"}
	}
	if explainFindingsRE.MatchString(s) || recapRE.MatchString(s) {
		kind := KindExplainFindings
		if !ctx.ActiveSession && !ctx.HasFindings {
			kind = KindQuestion // no prior findings to reference
		}
		return Result{Kind: kind, Confidence: 0.9, Constraints: cons, Reason: "references prior findings or results"}
	}

	// Task change / pivot intent.
	if changePrefixRE.MatchString(s) {
		if len(targets) > 0 || actionRE.MatchString(s) {
			return Result{
				Kind: KindInvestigation, Confidence: 0.9, Constraints: cons,
				Supersedes: true, Reason: "explicit task change with a new objective",
			}
		}
		return Result{Kind: KindChangeTask, Confidence: 0.92, Constraints: cons, NeedsClarification: true, Reason: "task change without a replacement objective"}
	}

	// Continue an existing investigation (not "continue to scan example.com" as a new task).
	if continueRE.MatchString(s) && ctx.ActiveSession && len(targets) == 0 {
		return Result{Kind: KindContinue, Confidence: 0.95, Constraints: cons, Reason: "continue active session"}
	}
	// Affirmative start / go-ahead during an active session resumes the investigation
	// instead of falling through to tool-less smalltalk.
	if ctx.ActiveSession && len(targets) == 0 && affirmativeStartRE.MatchString(effective) {
		return Result{Kind: KindContinue, Confidence: 0.93, Constraints: cons, Reason: "affirmative start inside active session"}
	}

	// Explicit tool prohibition keeps the request conversational even when a target appears.
	if cons.NoTools {
		return Result{Kind: KindQuestion, Confidence: 0.9, Constraints: cons, Reason: "explicit no-tool constraint"}
	}

	// Solving a CTF / challenge + a local file or flag mention is an autonomous
	// file-mode task, not smalltalk and not a chat-only question.
	if !strings.HasSuffix(s, "?") && ctfRequestRE.MatchString(s) &&
		(localFileRefRE.MatchString(s) || actionRE.MatchString(effective) || strings.Contains(lower, "solve") || strings.Contains(lower, "crack")) {
		return Result{Kind: KindCTF, Confidence: 0.95, Constraints: cons,
			Reason: "CTF/challenge solve request with local file or flag objective"}
	}

	// Action verb + target (or pending/current scope) means an active investigation.
	hasAction := actionRE.MatchString(effective)
	if hasAction && (len(targets) > 0 || ctx.PendingScope || ctx.ActiveSession) {
		return Result{Kind: KindInvestigation, Confidence: 0.9, Constraints: cons, Reason: "explicit investigative action"}
	}
	// Bare target (e.g. "example.com" or "https://host/path") starts an investigation.
	if len(targets) > 0 && !questionStartRE.MatchString(s) && !strings.HasSuffix(s, "?") {
		return Result{Kind: KindInvestigation, Confidence: 0.85, Constraints: cons, Reason: "target named without a question"}
	}
	if hasAction && !questionStartRE.MatchString(s) {
		// Action without any target or scope: ask for essential information.
		return Result{
			Kind: KindInvestigation, Confidence: 0.85, Constraints: cons,
			NeedsClarification: true, Reason: "investigative action without a target",
		}
	}
	if questionStartRE.MatchString(s) || strings.HasSuffix(s, "?") || researchQuestionRE.MatchString(s) {
		return Result{Kind: KindQuestion, Confidence: 0.88, Constraints: cons, Reason: "informational question"}
	}
	if ctx.ActiveSession && (ctx.Running || ctx.PendingScope) {
		// Short free-form follow-up during an active session continues the work.
		return Result{Kind: KindContinue, Confidence: 0.6, Constraints: cons, Reason: "follow-up inside active session"}
	}
	return Result{Kind: KindSmalltalk, Confidence: 0.55, Constraints: cons, Reason: "unstructured conversational input"}
}

// NeedsResearchTools reports whether a conversational turn should expose OSM's
// public web research tools. Greetings, smalltalk, and tool-prohibited turns
// never receive tool schemas; this avoids tool-choice errors on small models
// and unnecessary tool calls on casual messages. Informational questions keep
// the existing public research capability.
func NeedsResearchTools(r Result, _ string) bool {
	return !r.Constraints.NoTools && r.Kind == KindQuestion
}
