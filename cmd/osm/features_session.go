package main

import (
	"caesar-osm/modules/ctf"
	"caesar-osm/modules/tools"
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// /lessons [forget NAME]
func (a *App) handleLessons(arg string) {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".osm", "lessons")
	fields := strings.Fields(strings.TrimSpace(arg))
	if len(fields) == 2 && fields[0] == "forget" {
		target := filepath.Join(dir, fields[1])
		if err := os.RemoveAll(target); err != nil {
			a.ui.Err(err.Error())
			return
		}
		a.ui.Success("Removed lesson: " + fields[1])
		return
	}
	ls := tools.Skills(dir)
	if len(ls) == 0 {
		a.ui.Info("No learned lessons yet in " + dir)
		return
	}
	var rows [][]string
	for _, l := range ls {
		rows = append(rows, []string{l.Name, truncateRunes(l.Desc, 70)})
	}
	a.ui.RenderTable([]string{"Lesson", "Description"}, rows)
}

// /jobs [stop N]
func (a *App) handleJobs(arg string) {
	a.mu.Lock()
	t := a.tools
	a.mu.Unlock()
	if t == nil {
		a.ui.Info("No active session or background jobs.")
		return
	}
	fields := strings.Fields(strings.TrimSpace(arg))
	if len(fields) == 2 && fields[0] == "stop" {
		id, err := strconv.Atoi(fields[1])
		if err != nil {
			a.ui.Warn("Usage: /jobs stop <id>")
			return
		}
		if err := t.StopJob(id); err != nil {
			a.ui.Err(err.Error())
			return
		}
		a.ui.Success(fmt.Sprintf("Stopped job #%d", id))
		return
	}
	jobs := t.Jobs()
	if len(jobs) == 0 {
		a.ui.Info("No background jobs.")
		return
	}
	var rows [][]string
	for _, j := range jobs {
		status := fmt.Sprintf("exit %d", j.Exit)
		if j.Running {
			status = "running"
		}
		rows = append(rows, []string{
			fmt.Sprintf("%d", j.ID),
			status,
			j.Took.Round(time.Second).String(),
			truncateRunes(j.Command, 55),
		})
	}
	a.ui.RenderTable([]string{"ID", "Status", "Elapsed", "Command"}, rows)
}

// /agents [N | stop N]
func (a *App) handleAgents(arg string) {
	a.mu.Lock()
	eng := a.engine
	a.mu.Unlock()
	if eng == nil {
		a.ui.Info("No active agent engine.")
		return
	}
	fields := strings.Fields(strings.TrimSpace(arg))
	if len(fields) == 2 && fields[0] == "stop" {
		id, err := strconv.Atoi(fields[1])
		if err != nil {
			a.ui.Warn("Usage: /agents stop <id>")
			return
		}
		if err := eng.StopHelper(id); err != nil {
			a.ui.Err(err.Error())
			return
		}
		a.ui.Success(fmt.Sprintf("Stopped helper agent #%d", id))
		return
	}
	helpers := eng.Helpers()
	if len(helpers) == 0 {
		a.ui.Info("No helper agents started in this run.")
		return
	}
	if len(fields) == 1 {
		if id, err := strconv.Atoi(fields[0]); err == nil {
			for _, h := range helpers {
				if h.ID == id {
					a.ui.PrintMarkdown(fmt.Sprintf("### Agent #%d (%s)\n- **Status:** %s\n- **Task:** %s\n- **Steps:** %d · **Tokens:** %d\n\n%s",
						h.ID, cmp.Or(h.Title, h.Kind, "helper"), h.Status, h.Task, h.Steps, h.Tokens, h.Report))
					return
				}
			}
			a.ui.Warn(fmt.Sprintf("Helper agent #%d not found.", id))
			return
		}
	}
	var rows [][]string
	for _, h := range helpers {
		rows = append(rows, []string{
			fmt.Sprintf("%d", h.ID),
			cmp.Or(h.Title, h.Kind, "helper"),
			h.Status,
			fmt.Sprintf("%d", h.Steps),
			truncateRunes(h.Task, 45),
		})
	}
	a.ui.RenderTable([]string{"ID", "Role", "Status", "Steps", "Task"}, rows)
}

func (a *App) checkpointBase() string {
	a.mu.Lock()
	dir := a.sessionDir
	a.mu.Unlock()
	if dir != "" {
		return filepath.Join(dir, "checkpoints")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".osm", "checkpoints")
}

// /checkpoint
func (a *App) handleCheckpoint() {
	cwd, err := os.Getwd()
	if err != nil {
		a.ui.Err(err.Error())
		return
	}
	base := a.checkpointBase()
	_ = os.MkdirAll(base, 0o700)
	entries, _ := os.ReadDir(base)
	id := len(entries) + 1
	dest := filepath.Join(base, fmt.Sprintf("%03d-%s", id, time.Now().Format("150405")))
	if err := copyWorkDir(cwd, dest); err != nil {
		a.ui.Err("Checkpoint failed: " + err.Error())
		return
	}
	a.ui.Success(fmt.Sprintf("Saved checkpoint #%d (%s)", id, dest))
}

// /undo [list | N]
func (a *App) handleUndo(arg string) {
	base := a.checkpointBase()
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) == 0 {
		a.ui.Info("No checkpoints saved yet. Use `/checkpoint` first.")
		return
	}
	arg = strings.TrimSpace(arg)
	if arg == "list" {
		var rows [][]string
		for i, e := range entries {
			rows = append(rows, []string{fmt.Sprintf("%d", i+1), e.Name()})
		}
		a.ui.RenderTable([]string{"#", "Checkpoint"}, rows)
		return
	}
	idx := len(entries)
	if arg != "" {
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > len(entries) {
			a.ui.Warn(fmt.Sprintf("Usage: /undo [list | 1..%d]", len(entries)))
			return
		}
		idx = n
	}
	src := filepath.Join(base, entries[idx-1].Name())
	cwd, err := os.Getwd()
	if err != nil {
		a.ui.Err(err.Error())
		return
	}
	if err := copyWorkDir(src, cwd); err != nil {
		a.ui.Err("Restore failed: " + err.Error())
		return
	}
	a.ui.Success(fmt.Sprintf("Restored working directory from checkpoint #%d (%s)", idx, entries[idx-1].Name()))
}

func copyWorkDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return err
		}
		name := d.Name()
		if name == ".git" || name == "checkpoints" || name == "refrence-code" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

// /ctf [FILE|DIR|URL] [description]
//
// Handles three cases:
//  1. No argument  — solve the CTF in the current working directory.
//  2. Local file/dir — extract archives if needed, register every mentioned
//     directory in extraDirs so the agent can read and write it, and
//     auto-promote the approval mode to yolo (write/exec calls on a local CTF
//     sandbox should not require interactive confirmation).
//  3. URL or free-text — treat the whole arg as the investigation prompt.
//
// Local paths may appear anywhere in the description, not only as the first
// token (e.g. "/ctf solve this ctf linux_chal.tar and here the path
// /home/bilal/Desktop/bilal").
func (a *App) handleCTF(ctx context.Context, arg string) {
	a.mu.Lock()
	a.activeCTF = true
	a.mu.Unlock()

	arg = strings.TrimSpace(arg)
	resolved := ctfResolvePaths(arg)

	// Remember the challenge location: the engine's flag gate uses it to decide
	// which executions are challenge-derived proof.
	prof := ctf.Classify(ctf.ChallengeInput{
		TargetPath: resolved.workDir,
		Notes:      resolved.prompt,
	})
	a.mu.Lock()
	a.ctfDir = resolved.workDir
	a.ctfKind = string(prof.Kind)
	a.mu.Unlock()

	// Register all discovered directories plus cwd so bare /ctf works and the
	// agent can reach sibling files the user mentioned in the description.
	dirs := slices.Clone(resolved.extraDirs)
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		dirs = append(dirs, cwd)
	}
	a.mu.Lock()
	for _, d := range dirs {
		if d == "" {
			continue
		}
		abs, err := filepath.Abs(d)
		if err != nil || slices.Contains(a.extraDirs, abs) {
			continue
		}
		a.extraDirs = append(a.extraDirs, abs)
	}
	a.mu.Unlock()

	// File-mode CTFs should not block on approval prompts. Auto-promote to
	// yolo unless the user has already chosen a stricter explicit mode.
	if len(resolved.extraDirs) > 0 {
		if strings.ToLower(a.cfg.ApprovalMode) == "" || strings.ToLower(a.cfg.ApprovalMode) == "auto_safe" {
			a.cfg.ApprovalMode = "yolo"
			a.ui.Info("Approval mode automatically set to yolo for local CTF (no network scope).")
		}
	}

	if len(prof.Engines) > 0 {
		a.ui.Info(fmt.Sprintf("CTF triage: kind=%s engines=%s", prof.Kind, strings.Join(prof.Engines, " -> ")))
	}
	prompt := ctfTaskPrompt(resolved.workDir, resolved.prompt)
	a.StartInvestigation(ctx, prompt, "")
}

// ctfTaskPrompt builds the investigation prompt for /ctf, preserving the
// user's wording when present and appending a compact CTF playbook.
func ctfTaskPrompt(workDir, userPrompt string) string {
	dir := workDir
	if dir == "" {
		dir = "the current working directory"
	}
	var b strings.Builder
	if strings.TrimSpace(userPrompt) != "" {
		b.WriteString(strings.TrimSpace(userPrompt))
	} else {
		fmt.Fprintf(&b, "Solve the CTF challenge in %s and find the flag.", dir)
	}
	if listing := ctfFileListing(workDir); listing != "" {
		fmt.Fprintf(&b, "\n\nInitial file listing (including dotfiles):\n%s", listing)
	}
	if reHint := detectREDecompilerHint(workDir); reHint != "" {
		fmt.Fprintf(&b, "\n\n%s", reHint)
	}
	fmt.Fprintf(&b, `

CTF strategy (challenge files in %s):
1. Start with a full recursive listing including dotfiles (find %s -maxdepth 8 -ls). Extract every nested archive into its own folder and inspect file types, strings, and executables. Stay inside %s: do not go hunting for the challenge elsewhere on disk.
2. Try every discovered password against EVERY encrypted archive. Passwords often hide in dotfiles, executable output, or the printable ASCII bytes of noise files (bytes 32..126).
3. When you find a wordlist (a file with many candidate passwords), run the ENTIRE list against the encrypted archive from disk, never a few hand-picked lines:
   while IFS= read -r w; do unzip -q -P "$w" -t ARCHIVE.zip >/dev/null 2>&1 && { echo "PASSWORD=$w"; break; }; done < WORDLIST.txt
   (or use zip2john + john --wordlist=WORDLIST.txt). If the list has a few unusual long entries that share a common substring or suffix, also try those shared parts and variants: planted hints often embed the real password inside longer decoy lines. Check base64, ROT13, hex, and Caesar on anything named pass/password/flag.
4. Do not cat large files or dump wordlists/binary data into context; use head, grep, or process them on disk with a script.
5. Attempt a ZipCrypto known-plaintext attack (bkcrack) ONLY with >=12 contiguous known plaintext bytes whose CRC-32 matches an entry's CRC-32; verify the CRC first before running a long attack.
6. For commands that may exceed the 5-minute foreground timeout, use os_exec with background=true and monitor via os_proc (shell & jobs die with the sandbox).
7. For Windows .NET / Mono / ConfuserEx binaries: prefer a real decompiler (ilspycmd via tool_ensure, monodis, de4dot) when available; if unavailable, use locally installed dotnet with System.Reflection.Metadata or cached Mono.Cecil to read the #US (user strings) and #Strings heaps, then disassemble the IL of the flag/message-box method. ConfuserEx uses opaque switch state machines (v = (v * mul) ^ xor; switch (v modulo N)) to reorder string fragments: read the initial seed and mul/xor constants from the IL, simulate the uint32 state machine to get the exact case order, and map each case to its ldstr token in #US before concatenating. Embedded .resources with PADPADP are often empty decoys. HARD RULE: never write a script that prints a candidate flag you assembled by hand or guessed the order of; every character of the reported flag must be computed by a decoder, state-machine emulator, or verifier over the binary. If you only have the unordered fragments, keep decoding — do not guess. Also preserve the challenge's exact flag format: a bare hash answer must not be wrapped in flag{...} unless the binary/verifier produces that wrapper.
8. Adapt to the challenge category from observed evidence: ELF/pwn -> checksec, readelf, objdump, ltrace, gdb, pwntools/ropper (for keygen/crackme binaries, prefer pseudocode/decompilation via r2/ghidra if available, carefully trace the exact transform without confusing xor zeroing or stack canaries for cipher ops, and write a Python invert-and-verify script against the real binary instead of patching checks in gdb or looping on broken gdb -batch commands); crypto -> identify encoding/cipher from constants and use python3/openssl/z3/RsaCtfTool; forensics/stego -> binwalk, exiftool, zsteg, foremost, strings, xxd; web/URL/authorized network targets -> curl and http_request with scope enforcement, jq, ffuf, sqlmap. Load the matching playbook with load "ctf-<category>" (e.g. ctf-reverse, ctf-pwn, ctf-crypto, ctf-forensics, ctf-web) or "solve-challenge" when the first observation identifies the category.
9. Tool selection: use tool_ensure with action "inspect" or "list" once to see what is already available; call tool_ensure with action "ensure" only for a specific missing tool needed by your current hypothesis. If installation requires sudo/root and no isolated method works, report the exact command from install_hint to the user and continue with local techniques — do not loop on package managers. On unfamiliar errors or dead ends, call failure_recover with the exact command, exit code and stderr; web research results are hypotheses only, never proof of a flag.
10. Stop as soon as a flag is verified in real tool output and report the exact flag; do not guess flags and do not keep probing after the goal is met.`, dir, dir, dir)
	return b.String()
}

// detectREDecompilerHint inspects locally installed reverse-engineering and
// decompilation binaries so the agent knows immediately which pseudocode tool
// is available instead of probing blindly.
func detectREDecompilerHint(workDir string) string {
	var decompilers, helpers []string
	for _, bin := range []string{"r2", "radare2", "rizin", "analyzeHeadless", "ghidra"} {
		if _, err := exec.LookPath(bin); err == nil {
			decompilers = append(decompilers, bin)
		}
	}
	for _, bin := range []string{"objdump", "readelf", "ltrace", "gdb", "nm", "strings"} {
		if _, err := exec.LookPath(bin); err == nil {
			helpers = append(helpers, bin)
		}
	}
	if len(decompilers) == 0 && len(helpers) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Detected local RE/analysis tools:")
	if len(decompilers) > 0 {
		fmt.Fprintf(&b, "\n- Decompilers available: %s", strings.Join(decompilers, ", "))
		switch decompilers[0] {
		case "r2", "radare2", "rizin":
			fmt.Fprintf(&b, "\n- Quick pseudocode command: %s -q -c \"aaa; afl; pdc @ main\" <binary>", decompilers[0])
		case "analyzeHeadless":
			b.WriteString("\n- Quick headless Ghidra decompile: analyzeHeadless /tmp/ghidra_proj proj -import <binary> -deleteProject")
		}
	} else {
		b.WriteString("\n- Decompilers available: none (r2/radare2/rizin/ghidra not installed; use objdump -d + ltrace, or ask user to install radare2/rizin for pseudocode)")
	}
	if len(helpers) > 0 {
		fmt.Fprintf(&b, "\n- Static/dynamic helpers: %s", strings.Join(helpers, ", "))
	}
	if workDir != "" {
		fmt.Fprintf(&b, "\n- Target directory: %s", workDir)
	}
	return b.String()
}

// ctfFileListing returns a compact recursive listing of a local CTF directory,
// including dotfiles, so the agent starts with exact paths instead of guessing.
func ctfFileListing(dir string) string {
	if dir == "" || !fileExists(dir) {
		return ""
	}
	var b strings.Builder
	count := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir || count >= 60 || b.Len() >= 6000 {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return nil
		}
		if d.IsDir() {
			fmt.Fprintf(&b, "%s/\n", rel)
		} else if info, err := d.Info(); err == nil {
			fmt.Fprintf(&b, "%s (%d bytes)\n", rel, info.Size())
		} else {
			fmt.Fprintf(&b, "%s\n", rel)
		}
		count++
		return nil
	})
	return strings.TrimSpace(b.String())
}

// ctfPaths holds the local locations discovered in a /ctf request.
type ctfPaths struct {
	workDir   string   // primary directory to solve in (archives extracted)
	extraDirs []string // every directory the agent may read and write
	prompt    string   // user's description (may be empty)
}

// ctfResolvePaths scans every word of a /ctf argument for local files or
// directories, extracts archives, and returns the primary work directory plus
// all directories the agent should be able to access.
func ctfResolvePaths(arg string) (res ctfPaths) {
	workDir, rest := ctfResolveLocalPath(arg)
	res.prompt = rest
	if workDir != "" {
		res.workDir = workDir
		res.extraDirs = append(res.extraDirs, workDir)
	}
	for _, token := range ctfLocalPaths(arg) {
		fi, err := os.Stat(token)
		if err != nil {
			continue
		}
		if fi.IsDir() {
			res.extraDirs = append(res.extraDirs, token)
			continue
		}
		if dest, ok := ctfExtractArchive(token); ok {
			res.extraDirs = append(res.extraDirs, dest)
			if res.workDir == "" {
				res.workDir = dest
			}
		} else {
			res.extraDirs = append(res.extraDirs, filepath.Dir(token))
		}
	}
	// Deduplicate while preserving order.
	seen := make(map[string]bool, len(res.extraDirs))
	dirs := res.extraDirs[:0]
	for _, d := range res.extraDirs {
		if !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	res.extraDirs = dirs
	return res
}

// ctfResolveLocalPath checks whether arg names a local file or directory. If it
// is an archive (tar, zip, gz, bz2, xz, 7z), it is extracted into a sibling
// directory and the extracted path is returned. If it is an existing directory,
// that directory is returned directly. The second return value carries any
// remaining free-text that should become part of the prompt.
//
// A filename or absolute path anywhere in the argument counts, not just the
// first word, so natural-language requests like "/ctf solve linux_chal.tar in
// /home/bilal/Desktop/bilal" resolve to the challenge directory.
//
// When a bare filename is not found relative to cwd, common locations are tried
// in order: parent directories of cwd, home directory, ~/Desktop,
// ~/Downloads, ~/Documents, ~/ctf, and ~/challenges.
//
// Returns ("", arg) when arg contains no local path (URL or plain text).
func ctfResolveLocalPath(arg string) (workDir, rest string) {
	if arg == "" {
		return "", ""
	}
	fields := strings.Fields(arg)
	candidate := cleanCTFToken(fields[0])
	if isCTFURL(candidate) {
		return "", arg
	}

	found := ""
	firstIsPath := ctfLooksLikePath(candidate) || ctfExistsRelative(candidate)
	if firstIsPath {
		found = ctfFindCandidate(candidate)
	}
	if found == "" {
		// Even when the first word looks like a path, a later token may be the
		// real one (e.g. a relative archive name followed by its directory).
		// The first word is description, not a path: look for a path later in
		// the text and keep the user's full wording as the prompt.
		for _, tok := range fields[1:] {
			if !ctfLooksLikePath(tok) {
				continue
			}
			if p := ctfFindCandidate(cleanCTFToken(tok)); p != "" {
				found = p
				return ctfWorkDirFor(found), arg
			}
		}
	}
	if found == "" {
		return "", arg
	}

	extra := ""
	if len(fields) > 1 {
		extra = strings.Join(fields[1:], " ")
	}
	return ctfWorkDirFor(found), extra
}

func ctfWorkDirFor(found string) string {
	if fi, err := os.Stat(found); err == nil && fi.IsDir() {
		return found
	}
	if dest, ok := ctfExtractArchive(found); ok {
		return dest
	}
	// Non-archive file: expose its parent directory.
	return filepath.Dir(found)
}

func isCTFURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func cleanCTFToken(s string) string {
	s = strings.Trim(s, "\"'")
	return strings.TrimRight(s, ".,;:!?)]}>")
}

// ctfLooksLikePath keeps ordinary prose words from matching same-named files
// in the search roots (e.g. "cat" matching a directory called cat).
func ctfLooksLikePath(s string) bool {
	if strings.ContainsAny(s, "/\\") || strings.HasPrefix(s, ".") {
		return true
	}
	if ext := strings.ToLower(filepath.Ext(s)); ext != "" && len(ext) <= 10 {
		return true
	}
	return strings.ContainsAny(s, "_-0123456789")
}

func ctfExistsRelative(s string) bool {
	abs, err := filepath.Abs(s)
	return err == nil && !filepath.IsAbs(s) && fileExists(abs)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// ctfLocalPaths returns every existing local path mentioned anywhere in arg.
func ctfLocalPaths(arg string) (paths []string) {
	seen := map[string]bool{}
	for _, raw := range strings.Fields(arg) {
		tok := cleanCTFToken(raw)
		if tok == "" || isCTFURL(tok) {
			continue
		}
		if !ctfLooksLikePath(tok) && !ctfExistsRelative(tok) {
			continue
		}
		found := ctfFindCandidate(tok)
		if found != "" && !seen[found] {
			seen[found] = true
			paths = append(paths, found)
		}
	}
	return paths
}

// ctfFindCandidate locates an existing path for name. It first resolves
// relative to cwd, then walks up parent directories, then checks common
// user directories (home, Desktop, Downloads, Documents, ctf, challenges).
func ctfFindCandidate(name string) string {
	// 1. Absolute path or cwd-relative path.
	if abs, err := filepath.Abs(name); err == nil && fileExists(abs) {
		return abs
	}
	// Only do broader search when candidate has no directory component
	// (i.e. the user typed a plain filename, not a path like ../foo/bar).
	if filepath.Base(name) != name {
		return ""
	}
	// 2. Walk parent directories of cwd.
	if cwd, err := os.Getwd(); err == nil {
		dir := cwd
		for {
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
			check := filepath.Join(dir, name)
			if fileExists(check) {
				return check
			}
		}
	}
	// 3. Common user directories.
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	for _, base := range []string{
		home,
		filepath.Join(home, "Desktop"),
		filepath.Join(home, "Downloads"),
		filepath.Join(home, "Documents"),
		filepath.Join(home, "ctf"),
		filepath.Join(home, "challenges"),
	} {
		check := filepath.Join(base, name)
		if fileExists(check) {
			return check
		}
		// Also check one level deep (e.g. ~/Desktop/bilal/linux_chal.tar).
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			deep := filepath.Join(base, e.Name(), name)
			if fileExists(deep) {
				return deep
			}
		}
	}
	return ""
}

// ctfExtractArchive extracts a supported archive into a sibling directory and
// returns that directory. It returns ("", false) when the file is not a known
// archive or extraction failed.
func ctfExtractArchive(abs string) (string, bool) {
	lower := strings.ToLower(abs)
	var argv []string
	switch {
	case strings.HasSuffix(lower, ".tar") ||
		strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") ||
		strings.HasSuffix(lower, ".tar.bz2") || strings.HasSuffix(lower, ".tbz2") ||
		strings.HasSuffix(lower, ".tar.xz") || strings.HasSuffix(lower, ".txz") ||
		strings.HasSuffix(lower, ".tar.zst"):
		argv = []string{"tar", "-xf", abs}
	case strings.HasSuffix(lower, ".zip"):
		// Empty password prevents unzip from blocking on an interactive prompt
		// for encrypted archives; the agent can crack them later.
		argv = []string{"unzip", "-o", "-P", "", abs}
	case strings.HasSuffix(lower, ".7z"):
		argv = []string{"7z", "x", abs, "-y"}
	default:
		return "", false
	}
	dest := ctfExtractDir(abs)
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return "", false
	}
	argv = append(argv, archiveExtractTarget(argv[0], dest)...)
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		// Extraction failed; fall back to the archive's own directory so the
		// agent can still try to work with the raw file.
		_ = out
		return "", false
	}
	return dest, true
}

func archiveExtractTarget(tool, dest string) []string {
	switch tool {
	case "tar":
		return []string{"-C", dest}
	case "unzip":
		return []string{"-d", dest}
	case "7z":
		return []string{"-o" + dest}
	}
	return nil
}

// ctfExtractDir returns the path where an archive should be extracted.
// It strips common archive suffixes and uses that as the destination name.
func ctfExtractDir(archivePath string) string {
	base := filepath.Base(archivePath)
	for _, sfx := range []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tar", ".zip", ".7z"} {
		if strings.HasSuffix(strings.ToLower(base), sfx) {
			base = base[:len(base)-len(sfx)]
			break
		}
	}
	return filepath.Join(filepath.Dir(archivePath), base)
}

// /clip
func (a *App) showClip() {
	home, _ := os.UserHomeDir()
	clipFile := filepath.Join(home, ".osm", "clipboard.txt")
	if b, err := os.ReadFile(clipFile); err == nil && strings.TrimSpace(string(b)) != "" {
		a.ui.PrintMarkdown(string(b))
		return
	}
	a.mu.Lock()
	lc := a.lastClip
	a.mu.Unlock()
	if lc == "" {
		a.ui.Info("Clipboard is empty.")
		return
	}
	a.ui.PrintMarkdown(lc)
}
