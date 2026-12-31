package main

import (
	"bufio"
	"fmt"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
	"os"
	"strings"
	"unicode/utf8"
)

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
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, oldState)
		restoreTerminalState()
	}()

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
		fmt.Printf(
			"\r\x1b[2K\x1b[1;36m%s\x1b[0m  \x1b[90m(↑/↓ move · type to filter · Enter select · Esc cancel)\x1b[0m",
			title,
		)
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
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, oldState)
		restoreTerminalState()
	}()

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
