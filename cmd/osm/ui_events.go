package main

import (
	"caesar-osm/modules/loop"
	"fmt"
	"strings"
	"time"
)

// HandleEvent renders one typed UIEvent from the EventBus.
func (u *UI) HandleEvent(ev UIEvent) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if ev.Kind == EvActivity {
		u.setActivityLocked(ev.Text)
		return
	}
	u.beginOutputLocked()
	defer u.endOutputLocked()

	switch ev.Kind {
	case EvPhase:
		u.endStreamLocked()
		u.streamBuf.Reset()
		fmt.Fprintf(u.out, "\n%s %s\n", u.theme.AgentBadge.Render("PHASE"), u.theme.Accent.Render(ev.Text))

	case EvStep:
		u.endStreamLocked()
		tps := ""
		if ev.TPS > 0 {
			tps = fmt.Sprintf(" · %.1f tok/s", ev.TPS)
		}
		prefix := ""
		if ev.Sub > 0 {
			prefix = fmt.Sprintf("[helper-%d] ", ev.Sub)
		}
		line := fmt.Sprintf("── %sstep %d · %d in / %d out tokens%s ──", prefix, ev.Step, ev.Prompt, ev.Gen, tps)
		fmt.Fprintf(u.out, "%s\n", u.theme.Dim.Render(line))

	case EvToolStart:
		u.endStreamLocked()
		u.streamBuf.Reset()
		args := compactToolArgs(ev.Tool, ev.Args, 90)
		fmt.Fprintf(u.out, "%s %s %s\n",
			u.theme.ToolBadge.Render(ev.Tool),
			u.theme.ExecID.Render("["+ev.ExecID+"]"),
			u.theme.Dim.Render(args))

	case EvToolChunk:
		u.clearThinkingLocked()
		if ev.Chunk == "" {
			return
		}
		clean := loop.Clean(ev.Chunk)
		printed := false
		for _, line := range strings.Split(clean, "\n") {
			if line == "" {
				continue
			}
			fmt.Fprintf(u.out, "  %s %s %s\n",
				u.theme.ExecID.Render(ev.ExecID),
				u.theme.StreamPipe.Render("│"),
				truncateRunes(line, max(40, u.width-18)))
			printed = true
		}
		if printed && ev.ExecID != "" {
			if u.streamedExecs == nil {
				u.streamedExecs = make(map[string]bool)
			}
			u.streamedExecs[ev.ExecID] = true
		}

	case EvToolDone:
		u.endStreamLocked()
		status := u.theme.Success.Render("done")
		if ev.Result.Blocked != "" {
			status = u.theme.Warning.Render("blocked: " + ev.Result.Blocked)
		} else if !ev.Result.Ran {
			status = u.theme.Warning.Render("not run")
		} else if ev.Result.Exit != 0 {
			status = u.theme.Error.Render(fmt.Sprintf("exit %d", ev.Result.Exit))
		}
		took := ""
		if ev.Result.Took > 0 {
			took = fmt.Sprintf(" (%s)", ev.Result.Took.Round(time.Millisecond))
		}
		idPart := ""
		if ev.ExecID != "" {
			idPart = " " + u.theme.ExecID.Render("["+ev.ExecID+"]")
		} else if args := compactToolArgs(ev.Tool, ev.Args, 70); args != "" {
			idPart = " " + u.theme.Dim.Render(args)
		}
		fmt.Fprintf(u.out, "  %s%s %s%s\n",
			u.theme.ToolBadge.Render(ev.Tool),
			idPart,
			status,
			u.theme.Dim.Render(took))

		alreadyStreamed := ev.ExecID != "" && u.streamedExecs[ev.ExecID]
		if ev.ExecID != "" {
			delete(u.streamedExecs, ev.ExecID)
		}
		if !alreadyStreamed && ev.Result.Blocked == "" {
			clean := loop.Clean(ev.Out)
			if preview := formatToolPreview(ev.Tool, clean, 4, max(50, u.width-10)); preview != "" {
				for _, line := range strings.Split(preview, "\n") {
					fmt.Fprintf(u.out, "    %s %s\n", u.theme.StreamPipe.Render("⎿"), u.theme.Dim.Render(line))
				}
			}
			if debugEnabled() && clean != "" {
				for _, line := range strings.Split(previewOutput(clean, 12, max(120, u.width)), "\n") {
					fmt.Fprintf(u.out, "    %s %s\n", u.theme.Dim.Render("debug:"), u.theme.Dim.Render(line))
				}
			}
		}

	case EvLLMThinking:
		if !u.streamed && !u.thinking {
			u.thinking = true
			u.setActivityLocked("OSM is thinking...")
		}

	case EvLLMToken:
		u.clearThinkingLocked()
		u.stopActivityLocked()
		if !u.streamed {
			u.streamBuf.Reset()
			fmt.Fprintf(u.out, "\n%s\n", u.theme.AgentBadge.Render("OSM"))
			u.streamed = true
		}
		clean := loop.Clean(ev.Chunk)
		u.streamBuf.WriteString(clean)
		fmt.Fprint(u.out, clean)

	case EvAnswer:
		u.stopActivityLocked()
		wasStreamed := u.streamed
		streamedText := strings.TrimSpace(u.streamBuf.String())
		u.endStreamLocked()
		u.streamBuf.Reset()
		cleanText := strings.TrimSpace(loop.Clean(ev.Text))
		if !wasStreamed && cleanText != "" && streamedText != cleanText {
			fmt.Fprintf(u.out, "\n%s\n%s\n", u.theme.AgentBadge.Render("OSM"), u.RenderMarkdown(cleanText))
		} else if wasStreamed {
			fmt.Fprintln(u.out)
		}

	case EvVerdict:
		u.endStreamLocked()
		v := ev.Verdict
		if v.OK {
			content := fmt.Sprintf("%s\nClaim: %s\nProof: %s",
				u.theme.Success.Render("✓ EVIDENCE ACCEPTED"),
				loop.Clean(v.Claim),
				u.theme.ExecID.Render(v.ExecID))
			fmt.Fprintln(u.out, u.theme.PassPanel.Render(content))
		} else {
			content := fmt.Sprintf("%s\nClaim: %s\nReason: %s",
				u.theme.Error.Render("✗ EVIDENCE REJECTED"),
				loop.Clean(v.Claim),
				loop.Clean(v.Reason))
			fmt.Fprintln(u.out, u.theme.FailPanel.Render(content))
		}

	case EvNote:
		u.endStreamLocked()
		fmt.Fprintf(u.out, "%s %s\n", u.theme.Dim.Render("•"), u.theme.Dim.Render(loop.Clean(ev.Text)))

	case EvUser:
		u.endStreamLocked()
		fmt.Fprintf(u.out, "%s %s\n", u.theme.Accent.Render("↳ Queued instruction:"), loop.Clean(ev.Text))

	case EvBusy:
		u.endStreamLocked()
		msg := formatBusyMessage(ev.Text, max(50, u.width-6))
		if isRateLimitText(ev.Text) && !strings.HasPrefix(msg, "[") {
			msg = "[RATE LIMIT] " + msg
		}
		fmt.Fprintf(u.out, "%s %s\n", u.theme.Warning.Render("⏳"), u.theme.Dim.Render(msg))

	case EvDone:
		u.stopActivityLocked()
		u.endStreamLocked()
		if ev.Err != nil {
			fmt.Fprintln(u.out, u.theme.FailPanel.Render(u.theme.Error.Render(u.FormatError(ev.Err))))
		} else if ev.Status != "" {
			fmt.Fprintf(u.out, "\n%s %s\n", u.theme.AgentBadge.Render("STATUS"), u.theme.Val.Render(ev.Status))
		}
	}
}

func (u *UI) clearThinkingLocked() {
	u.thinking = false
}

func (u *UI) endStreamLocked() {
	u.thinking = false
	if u.streamed {
		fmt.Fprintln(u.out)
		u.streamed = false
	}
}
