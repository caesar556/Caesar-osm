package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// SlashItem describes one slash command in the interactive `/` autocomplete menu.
type SlashItem struct {
	Label  string
	Detail string
}

var slashMenuItems = []SlashItem{
	{Label: "/models", Detail: "[provider|provider/model]  pick model or switch provider"},
	{Label: "/connect", Detail: "[provider]  connect a preset or custom LLM provider"},
	{Label: "/test-provider", Detail: "[name]  test connectivity to an LLM provider"},
	{Label: "/new", Detail: "start a fresh conversation and session"},
	{Label: "/clear", Detail: "clear screen and start a fresh conversation"},
	{Label: "/resume", Detail: "[session-id]  continue an earlier investigation"},
	{Label: "/sessions", Detail: "list saved Blackboard investigation sessions"},
	{Label: "/open", Detail: "<session-id>  open a saved session"},
	{Label: "/retry", Detail: "send your last message again"},
	{Label: "/compact", Detail: "keep conversation summary, drop older messages"},
	{Label: "/goal", Detail: "[max N | status | clear | TEXT]  work toward a persistent objective"},
	{Label: "/ctf", Detail: "[URL] [description]  solve a CTF challenge in this folder or at URL"},
	{Label: "/recon", Detail: "[TARGET]  inspect or open recon maps"},
	{Label: "/graph", Detail: "inspect the active attack surface graph"},
	{Label: "/think", Detail: "[off|low|medium|high|xhigh]  reasoning effort (bare cycles)"},
	{Label: "/steps", Detail: "[N]  max tool steps per investigation"},
	{Label: "/scope", Detail: "<TARGETS | file PATH>  hosts/CIDRs/wildcards the agent may touch (!HOST excludes)"},
	{Label: "/workspace", Detail: "[NAME | new NAME | show | delete NAME]  per-target scope, rules, and accounts"},
	{Label: "/accounts", Detail: "[add NAME | from ID NAME | private NAME VAL | renew NAME CMD | forget NAME]  test accounts"},
	{Label: "/mode", Detail: "[ask|auto_safe|yolo|plan]  human-in-the-loop approval mode"},
	{Label: "/plan", Detail: "<task>  look only: read and plan without making changes"},
	{Label: "/tasks", Detail: "show the Blackboard task list"},
	{Label: "/findings", Detail: "show Evidence Gate verdicts and verified findings"},
	{Label: "/btw", Detail: "<question>  side question without mutating investigation state"},
	{Label: "/clip", Detail: "show the last copied text (~/.osm/clipboard.txt)"},
	{Label: "/copy", Detail: "copy the last assistant answer to clipboard"},
	{Label: "/context", Detail: "show context window budget and token estimate"},
	{Label: "/status", Detail: "show active session, scope, coverage, findings, and usage"},
	{Label: "/cost", Detail: "show token usage and call counts per role"},
	{Label: "/doctor", Detail: "check model server, sandbox, config, skills, and CLI tools"},
	{Label: "/skills", Detail: "list playbooks in ./skills and ~/.osm/skills"},
	{Label: "/lessons", Detail: "[forget NAME]  list or remove learned lessons (~/.osm/lessons)"},
	{Label: "/memory", Detail: "[show | add <note> | clear]  persistent notes"},
	{Label: "/report", Detail: "[FILE]  export verified findings (.md, .json, .sarif)"},
	{Label: "/writeup", Detail: "[FILE]  write a security report or CTF writeup"},
	{Label: "/export", Detail: "[FILE]  export conversation and findings as Markdown"},
	{Label: "/save-session", Detail: "[PARENT]  save full recon and session data under TARGET/SESSION-ID"},
	{Label: "/jobs", Detail: "[stop N]  list or stop background OS/agent jobs"},
	{Label: "/agents", Detail: "[N | stop N | max N]  inspect or control helper agents"},
	{Label: "/checkpoint", Detail: "save a snapshot of the working directory"},
	{Label: "/undo", Detail: "[list | N]  restore working directory from a checkpoint"},
	{Label: "/hooks", Detail: "[add <before|after> <tool_glob> <cmd> | clear]  tool hooks"},
	{Label: "/rules", Detail: "[header K: V | rate N | note TEXT | onebug | done H B | callback ADDR | clear]  program rules"},
	{Label: "/caido", Detail: "[connect [URL] | scope | off]  Caido proxy integration"},
	{Label: "/mcp", Detail: "[add <name> <url|cmd...> | remove <name>]  MCP servers"},
	{Label: "/tools", Detail: "show all agent tool groups and external pentest binaries"},
	{Label: "/install-tools", Detail: "[all | NAME...]  install missing pentest/recon CLI tools"},
	{Label: "/update-tools", Detail: "update installed pentest/recon CLI tools"},
	{Label: "/pause", Detail: "stop the active investigation and save state"},
	{Label: "/version", Detail: "show version"},
	{Label: "/help", Detail: "list commands and examples"},
	{Label: "/exit", Detail: "quit OSM"},
}

var slashAliases = map[string]string{
	"/model":       "/models",
	"/providers":   "/models",
	"/reset":       "/clear",
	"/usage":       "/cost",
	"/stats":       "/cost",
	"/todos":       "/tasks",
	"/config":      "/status",
	"/permissions": "/mode",
	"/rewind":      "/undo",
	"/bashes":      "/jobs",
	"/sessions":    "/sessions",
	"/quit":        "/exit",
	"/q":           "/exit",
	"/target":      "/scope",
	"/effort":      "/think",
	"/flags":       "/findings",
	"/helpers":     "/agents",
	"/ws":          "/workspace",
	"/workspaces":  "/workspace",
	"/cancel":      "/pause",
	"/stop":        "/pause",
}

// StartInputReader reads lines from stdin: uses raw-mode interactive `/` menu when stdin is a TTY,
// or buffered line scanning when piped/non-interactive.
func (a *App) StartInputReader(r *os.File) {
	if r == nil {
		r = os.Stdin
	}
	if !term.IsTerminal(int(r.Fd())) {
		a.StartStdinReader(r)
		return
	}
	go a.runInteractiveReader(r)
}

func (a *App) runInteractiveReader(r *os.File) {
	defer close(a.lineCh)
	var history []string

	for {
		// Wait until RunInteractive is ready for the next line so raw mode never
		// interferes with cooked-mode command/chat output.
		if _, ok := <-a.readyCh; !ok {
			return
		}

		a.promptMu.Lock()
		target := a.currentTargetLabel()
		prompt := a.ui.PromptString(target)
		a.promptMu.Unlock()

		line, ok := readInteractiveLine(r, prompt, history, a.running.Load)
		if !ok {
			return
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && (len(history) == 0 || history[len(history)-1] != trimmed) {
			history = append(history, trimmed)
		}
		a.lineCh <- line
	}
}

func filterSlashItems(prefix string) []SlashItem {
	p := strings.ToLower(strings.TrimSpace(prefix))
	if p == "" || !strings.HasPrefix(p, "/") {
		return nil
	}
	// Once user typed a space, they are typing arguments for a specific command.
	if strings.Contains(p, " ") {
		cmd := strings.Fields(p)[0]
		for _, it := range slashMenuItems {
			if it.Label == cmd {
				return []SlashItem{it}
			}
		}
		return nil
	}
	var out []SlashItem
	for _, it := range slashMenuItems {
		if strings.HasPrefix(it.Label, p) {
			out = append(out, it)
		}
	}
	return out
}

var ansiStripRE = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

func visibleWidth(s string) int {
	return utf8.RuneCountInString(ansiStripRE.ReplaceAllString(s, ""))
}

// enableCbreak puts the terminal into non-canonical, no-echo, no-ISIG input mode
// while preserving Oflag (OPOST | ONLCR) so concurrent/background \n output never stair-steps.
func enableCbreak(fd int) (*unix.Termios, error) {
	oldState, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	newState := *oldState
	newState.Iflag &^= unix.ICRNL | unix.IXON
	newState.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG | unix.IEXTEN
	newState.Cc[unix.VMIN] = 1
	newState.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &newState); err != nil {
		return nil, err
	}
	return oldState, nil
}

func readInteractiveLine(f *os.File, prompt string, history []string, isRunning func() bool) (string, bool) {
	fd := int(f.Fd())
	oldState, err := enableCbreak(fd)
	if err != nil {
		// Fallback to cooked mode if termios setup fails.
		fmt.Print(prompt)
		sc := bufio.NewScanner(f)
		if !sc.Scan() {
			return "", false
		}
		return sc.Text(), true
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, oldState) }()

	var buf []rune
	cursor := 0
	histIdx := len(history)
	menuIdx := 0
	menuDismissed := false
	prevMenuLines := 0
	promptCols := visibleWidth(prompt)

	clearMenu := func() {
		if prevMenuLines > 0 {
			for i := 0; i < prevMenuLines; i++ {
				fmt.Print("\r\n\x1b[2K")
			}
			fmt.Printf("\x1b[%dA", prevMenuLines)
			prevMenuLines = 0
		}
	}

	redraw := func() {
		clearMenu()
		text := string(buf)
		fmt.Printf("\r\x1b[2K%s%s", prompt, text)

		// Show slash menu if buffer starts with '/' and menu wasn't dismissed.
		var matches []SlashItem
		if !menuDismissed && strings.HasPrefix(text, "/") {
			matches = filterSlashItems(text)
		}
		if len(matches) > 0 {
			if menuIdx >= len(matches) {
				menuIdx = len(matches) - 1
			}
			if menuIdx < 0 {
				menuIdx = 0
			}
			maxShow := 8
			start := 0
			if menuIdx >= maxShow {
				start = menuIdx - maxShow + 1
			}
			end := min(len(matches), start+maxShow)
			w, _, _ := term.GetSize(fd)
			if w <= 0 {
				w = 100
			}

			lines := 0
			for i := start; i < end; i++ {
				it := matches[i]
				prefix := "  "
				if i == menuIdx {
					prefix = "\x1b[36;1m> \x1b[0m"
				}
				label := fmt.Sprintf("%-16s", it.Label)
				if i == menuIdx {
					label = "\x1b[36;1m" + label + "\x1b[0m"
				} else {
					label = "\x1b[1m" + label + "\x1b[0m"
				}
				detailMax := max(20, w-22)
				det := it.Detail
				if utf8.RuneCountInString(det) > detailMax {
					det = string([]rune(det)[:detailMax-1]) + "…"
				}
				fmt.Printf("\r\n\x1b[2K%s%s \x1b[90m%s\x1b[0m", prefix, label, det)
				lines++
			}
			if len(matches) > maxShow {
				fmt.Printf("\r\n\x1b[2K  \x1b[90m(%d/%d — ↑/↓ select, Tab fill, Enter run, Esc close)\x1b[0m", menuIdx+1, len(matches))
				lines++
			}
			// Move back up to the prompt line using relative cursor movement (scroll-safe).
			fmt.Printf("\x1b[%dA", lines)
			prevMenuLines = lines
		}

		// Position cursor at `promptCols + cursor` on the prompt line.
		col := promptCols + utf8.RuneCountInString(string(buf[:cursor]))
		if col > 0 {
			fmt.Printf("\r\x1b[%dC", col)
		} else {
			fmt.Print("\r")
		}
	}

	redraw()

	var lastCtrlC time.Time
	rb := make([]byte, 32)
	for {
		n, err := f.Read(rb)
		if err != nil || n == 0 {
			clearMenu()
			fmt.Print("\r\n")
			return "", false
		}
		data := rb[:n]
		for i := 0; i < len(data); {
			b := data[i]
			if b != 3 {
				lastCtrlC = time.Time{}
			}
			switch b {
			case 3: // Ctrl+C
				clearMenu()
				if len(buf) > 0 {
					buf = nil
					cursor = 0
					menuDismissed = false
					lastCtrlC = time.Time{}
					fmt.Print("^C\r\n")
					redraw()
					i++
					continue
				}
				if isRunning != nil && isRunning() {
					fmt.Print("^C\r\n")
					return "/pause", true
				}
				if !lastCtrlC.IsZero() && time.Since(lastCtrlC) < 3*time.Second {
					fmt.Print("\r\n")
					return "/exit", true
				}
				lastCtrlC = time.Now()
				fmt.Print("^C  \x1b[90mPress Ctrl+C again to quit.\x1b[0m\r\n")
				redraw()
				i++
				continue

			case 4: // Ctrl+D
				if len(buf) == 0 {
					clearMenu()
					fmt.Print("\r\n")
					return "", false
				}
				i++

			case 13, 10: // Enter
				text := string(buf)
				if !menuDismissed && strings.HasPrefix(text, "/") && !strings.Contains(text, " ") {
					matches := filterSlashItems(text)
					if len(matches) > 0 && menuIdx >= 0 && menuIdx < len(matches) {
						chosen := matches[menuIdx]
						// If command requires an argument (<...>), fill it so user can type args; otherwise execute.
						if strings.Contains(chosen.Detail, "<") && text != chosen.Label {
							buf = []rune(chosen.Label + " ")
							cursor = len(buf)
							redraw()
							i++
							continue
						}
						text = chosen.Label
					}
				}
				clearMenu()
				fmt.Print("\r\n")
				return text, true

			case 9: // Tab
				text := string(buf)
				if strings.HasPrefix(text, "/") && !strings.Contains(text, " ") {
					matches := filterSlashItems(text)
					if len(matches) > 0 && menuIdx >= 0 && menuIdx < len(matches) {
						chosen := matches[menuIdx].Label
						buf = []rune(chosen + " ")
						cursor = len(buf)
						menuIdx = 0
						redraw()
					}
				}
				i++

			case 127, 8: // Backspace
				if cursor > 0 {
					buf = append(buf[:cursor-1], buf[cursor:]...)
					cursor--
					menuIdx = 0
					menuDismissed = false
					redraw()
				}
				i++

			case 1: // Ctrl+A
				cursor = 0
				redraw()
				i++
			case 5: // Ctrl+E
				cursor = len(buf)
				redraw()
				i++
			case 21: // Ctrl+U
				buf = buf[cursor:]
				cursor = 0
				menuIdx = 0
				menuDismissed = false
				redraw()
				i++
			case 23: // Ctrl+W
				if cursor > 0 {
					j := cursor
					for j > 0 && unicode.IsSpace(buf[j-1]) {
						j--
					}
					for j > 0 && !unicode.IsSpace(buf[j-1]) {
						j--
					}
					buf = append(buf[:j], buf[cursor:]...)
					cursor = j
					menuIdx = 0
					redraw()
				}
				i++

			case 27: // ESC or CSI arrow sequence
				if i+2 < len(data) && data[i+1] == '[' {
					switch data[i+2] {
					case 'A': // Up
						text := string(buf)
						if !menuDismissed && strings.HasPrefix(text, "/") && len(filterSlashItems(text)) > 0 {
							if menuIdx > 0 {
								menuIdx--
							}
						} else if histIdx > 0 {
							histIdx--
							buf = []rune(history[histIdx])
							cursor = len(buf)
						}
						redraw()
					case 'B': // Down
						text := string(buf)
						matches := filterSlashItems(text)
						if !menuDismissed && strings.HasPrefix(text, "/") && len(matches) > 0 {
							if menuIdx < len(matches)-1 {
								menuIdx++
							}
						} else if histIdx < len(history)-1 {
							histIdx++
							buf = []rune(history[histIdx])
							cursor = len(buf)
						} else {
							histIdx = len(history)
							buf = nil
							cursor = 0
						}
						redraw()
					case 'C': // Right
						if cursor < len(buf) {
							cursor++
							redraw()
						}
					case 'D': // Left
						if cursor > 0 {
							cursor--
							redraw()
						}
					case 'H': // Home
						cursor = 0
						redraw()
					case 'F': // End
						cursor = len(buf)
						redraw()
					}
					i += 3
					continue
				}
				// Plain ESC: dismiss slash menu
				if !menuDismissed && strings.HasPrefix(string(buf), "/") {
					menuDismissed = true
					redraw()
				}
				i++

			default:
				if b >= 32 {
					r, sz := utf8.DecodeRune(data[i:])
					if r != utf8.RuneError || sz == 1 {
						buf = append(buf[:cursor], append([]rune{r}, buf[cursor:]...)...)
						cursor++
						menuIdx = 0
						menuDismissed = false
						redraw()
					}
					i += sz
				} else {
					i++
				}
			}
		}
	}
}

// PickerItem represents one selectable row in an interactive terminal list picker.
type PickerItem struct {
	Label  string
	Detail string
	Value  string
	Active bool
}

// pickFromList renders a filterable interactive list using cbreak mode (↑/↓ move, type to filter, Enter select, Esc cancel).
func pickFromList(f *os.File, title string, items []PickerItem) (PickerItem, bool) {
	if len(items) == 0 {
		return PickerItem{}, false
	}
	fd := int(f.Fd())
	oldState, err := enableCbreak(fd)
	if err != nil {
		return PickerItem{}, false
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, oldState) }()

	var filter []rune
	idx := 0
	for i, it := range items {
		if it.Active {
			idx = i
			break
		}
	}
	prevLines := 0

	matchesFor := func(q string) []PickerItem {
		q = strings.ToLower(strings.TrimSpace(q))
		if q == "" {
			return items
		}
		var out []PickerItem
		for _, it := range items {
			hay := strings.ToLower(it.Label + " " + it.Detail + " " + it.Value)
			if strings.Contains(hay, q) {
				out = append(out, it)
			}
		}
		return out
	}

	clearBlock := func() {
		if prevLines > 0 {
			for i := 0; i < prevLines; i++ {
				fmt.Print("\r\n\x1b[2K")
			}
			fmt.Printf("\x1b[%dA", prevLines)
			prevLines = 0
		}
	}

	redraw := func() {
		clearBlock()
		w, _, _ := term.GetSize(fd)
		if w <= 0 {
			w = 100
		}
		q := string(filter)
		matches := matchesFor(q)
		if idx >= len(matches) {
			idx = max(0, len(matches)-1)
		}
		fmt.Printf("\r\x1b[2K\x1b[1;36m%s\x1b[0m  \x1b[90m(↑/↓ move · type to filter · Enter select · Esc cancel)\x1b[0m", title)
		lines := 0
		fmt.Printf("\r\n\x1b[2K  \x1b[90mFilter:\x1b[0m %s", q)
		lines++

		maxShow := 10
		start := 0
		if idx >= maxShow {
			start = idx - maxShow + 1
		}
		end := min(len(matches), start+maxShow)
		if len(matches) == 0 {
			fmt.Print("\r\n\x1b[2K  \x1b[90m(no matching items)\x1b[0m")
			lines++
		} else {
			for i := start; i < end; i++ {
				it := matches[i]
				prefix := "  "
				if i == idx {
					prefix = "\x1b[36;1m> \x1b[0m"
				}
				mark := "  "
				if it.Active {
					mark = "\x1b[32m★ \x1b[0m"
				}
				lbl := it.Label
				if i == idx {
					lbl = "\x1b[36;1m" + lbl + "\x1b[0m"
				} else {
					lbl = "\x1b[1m" + lbl + "\x1b[0m"
				}
				det := ""
				if it.Detail != "" {
					maxDet := max(20, w-visibleWidth(it.Label)-12)
					d := it.Detail
					if utf8.RuneCountInString(d) > maxDet {
						d = string([]rune(d)[:maxDet-1]) + "…"
					}
					det = "  \x1b[90m" + d + "\x1b[0m"
				}
				fmt.Printf("\r\n\x1b[2K%s%s%s%s", prefix, mark, lbl, det)
				lines++
			}
			if len(matches) > maxShow {
				fmt.Printf("\r\n\x1b[2K  \x1b[90m(%d/%d)\x1b[0m", idx+1, len(matches))
				lines++
			}
		}
		fmt.Printf("\x1b[%dA", lines)
		prevLines = lines
		col := 10 + utf8.RuneCountInString(q)
		fmt.Printf("\r\x1b[%dC", col)
	}

	redraw()
	rb := make([]byte, 32)
	for {
		n, err := f.Read(rb)
		if err != nil || n == 0 {
			clearBlock()
			fmt.Print("\r\x1b[2K")
			return PickerItem{}, false
		}
		data := rb[:n]
		for i := 0; i < len(data); {
			b := data[i]
			switch b {
			case 3: // Ctrl+C
				clearBlock()
				fmt.Print("\r\x1b[2K")
				return PickerItem{}, false
			case 13, 10: // Enter
				matches := matchesFor(string(filter))
				clearBlock()
				fmt.Print("\r\x1b[2K")
				if len(matches) == 0 || idx < 0 || idx >= len(matches) {
					return PickerItem{}, false
				}
				return matches[idx], true
			case 127, 8: // Backspace
				if len(filter) > 0 {
					filter = filter[:len(filter)-1]
					idx = 0
					redraw()
				}
				i++
			case 27: // Esc or arrow
				if i+2 < len(data) && data[i+1] == '[' {
					matches := matchesFor(string(filter))
					switch data[i+2] {
					case 'A':
						if idx > 0 {
							idx--
						}
					case 'B':
						if idx < len(matches)-1 {
							idx++
						}
					}
					redraw()
					i += 3
					continue
				}
				clearBlock()
				fmt.Print("\r\x1b[2K")
				return PickerItem{}, false
			default:
				if b >= 32 {
					r, sz := utf8.DecodeRune(data[i:])
					if r != utf8.RuneError || sz == 1 {
						filter = append(filter, r)
						idx = 0
						redraw()
					}
					i += sz
				} else {
					i++
				}
			}
		}
	}
}

// readPromptValue reads a single line in cbreak mode with optional initial value and masking (Esc/Ctrl+C cancels).
func readPromptValue(f *os.File, prompt, initial string, mask bool) (string, bool) {
	fd := int(f.Fd())
	oldState, err := enableCbreak(fd)
	if err != nil {
		fmt.Print(prompt)
		sc := bufio.NewScanner(f)
		if !sc.Scan() {
			return "", false
		}
		return strings.TrimSpace(sc.Text()), true
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, oldState) }()

	buf := []rune(initial)
	redraw := func() {
		shown := string(buf)
		if mask && len(buf) > 0 {
			shown = strings.Repeat("*", len(buf))
		}
		fmt.Printf("\r\x1b[2K%s%s", prompt, shown)
	}
	redraw()

	rb := make([]byte, 32)
	for {
		n, err := f.Read(rb)
		if err != nil || n == 0 {
			fmt.Print("\r\n")
			return "", false
		}
		data := rb[:n]
		for i := 0; i < len(data); {
			b := data[i]
			switch b {
			case 3: // Ctrl+C
				fmt.Print("\r\n")
				return "", false
			case 27: // Esc (ignore CSI)
				if i+2 < len(data) && data[i+1] == '[' {
					i += 3
					continue
				}
				fmt.Print("\r\n")
				return "", false
			case 13, 10: // Enter
				fmt.Print("\r\n")
				return strings.TrimSpace(string(buf)), true
			case 127, 8: // Backspace
				if len(buf) > 0 {
					buf = buf[:len(buf)-1]
					redraw()
				}
				i++
			default:
				if b >= 32 {
					r, sz := utf8.DecodeRune(data[i:])
					if r != utf8.RuneError || sz == 1 {
						buf = append(buf, r)
						redraw()
					}
					i += sz
				} else {
					i++
				}
			}
		}
	}
}
