package main

import (
	"bufio"
	"fmt"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ansiStripRE  = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	termiosMu    sync.Mutex
	savedTermios *unix.Termios
	savedTermFD  int = -1
)

// restoreTerminalState puts stdin back into its original cooked mode. Called by
// interactive readers on exit and by the signal handler before any hard exit,
// so Ctrl+C never leaves the terminal in cbreak/no-echo/no-ISIG mode.
func restoreTerminalState() {
	termiosMu.Lock()
	st, fd := savedTermios, savedTermFD
	savedTermios, savedTermFD = nil, -1
	termiosMu.Unlock()
	if st != nil && fd >= 0 {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, st)
	}
}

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
	termiosMu.Lock()
	cp := *oldState
	savedTermios, savedTermFD = &cp, fd
	termiosMu.Unlock()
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
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, oldState)
		restoreTerminalState()
	}()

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
				fmt.Printf(
					"\r\n\x1b[2K  \x1b[90m(%d/%d — ↑/↓ select, Tab fill, Enter run, Esc close)\x1b[0m",
					menuIdx+1, len(matches),
				)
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
