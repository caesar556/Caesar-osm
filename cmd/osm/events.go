package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"caesar-osm/modules/evidence"
	"caesar-osm/modules/loop"
	"caesar-osm/modules/tools"
)

// EventKind identifies typed events flowing from the OSM Runtime to the CMD presentation layer.
type EventKind string

const (
	EvStep        EventKind = "step"
	EvToolStart   EventKind = "tool_start"
	EvToolChunk   EventKind = "tool_chunk"
	EvToolDone    EventKind = "tool_done"
	EvLLMToken    EventKind = "llm_token"
	EvLLMThinking EventKind = "llm_thinking"
	EvAnswer      EventKind = "answer"
	EvVerdict     EventKind = "verdict"
	EvNote        EventKind = "note"
	EvUser        EventKind = "user"
	EvBusy        EventKind = "busy"
	EvPhase       EventKind = "phase"
	EvActivity    EventKind = "activity"
	EvDone        EventKind = "done"
)

// UIEvent is a typed, ordered event consumed by the terminal renderer.
type UIEvent struct {
	Kind    EventKind
	Time    time.Time
	ExecID  string
	Step    int
	Prompt  int
	Gen     int
	TPS     float64
	Tool    string
	Args    string
	Out     string
	Chunk   string
	Result  tools.Result
	Verdict evidence.Verdict
	Text    string
	Sub     int
	Status  string
	Err     error
}

// EventBus decouples the loop.Engine from terminal rendering using bounded Go channels.
// Critical safety/evidence/lifecycle events are delivered on `critical` (never dropped);
// high-volume streaming deltas (tool stdout/stderr chunks, LLM tokens) use `stream` with
// bounded buffering and throttling so the Agent Runtime is never blocked by slow terminal I/O.
type EventBus struct {
	critical    chan UIEvent
	stream      chan UIEvent
	done        chan struct{}
	closed      atomic.Bool
	wg          sync.WaitGroup
	execSeq     atomic.Uint64
	execMu      sync.Mutex
	activeExecs map[string][]string
}

// NewEventBus creates a bounded EventBus.
func NewEventBus() *EventBus {
	return &EventBus{
		critical:    make(chan UIEvent, 256),
		stream:      make(chan UIEvent, 512),
		done:        make(chan struct{}),
		activeExecs: make(map[string][]string),
	}
}

// EmitCritical sends a critical event (verdict, tool completion, step, answer, error) without dropping it.
func (b *EventBus) EmitCritical(ev UIEvent) {
	if b == nil || b.closed.Load() {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	select {
	case b.critical <- ev:
	case <-b.done:
	}
}

// EmitStream sends a high-volume streaming event without blocking the runtime if the buffer is full.
func (b *EventBus) EmitStream(ev UIEvent) {
	if b == nil || b.closed.Load() {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	select {
	case b.stream <- ev:
	case <-b.done:
	default:
		// Bounded backpressure: drop only intermediate streaming delta when terminal lags.
	}
}

// NextExecID allocates a unique, ordered execution ID for a live tool run.
func (b *EventBus) NextExecID() string {
	n := b.execSeq.Add(1)
	return fmt.Sprintf("exec-%04d", n)
}

// StartDispatcher launches the single-goroutine event dispatcher, ensuring WaitGroup registration
// happens synchronously before Close() can be called.
func (b *EventBus) StartDispatcher(ctx context.Context, handle func(UIEvent)) {
	b.wg.Add(1)
	go b.runDispatcher(ctx, handle)
}

func (b *EventBus) runDispatcher(ctx context.Context, handle func(UIEvent)) {
	defer b.wg.Done()
	for {
		// Prioritize critical events first.
		select {
		case ev := <-b.critical:
			handle(ev)
			continue
		default:
		}

		select {
		case ev := <-b.critical:
			handle(ev)
		case ev := <-b.stream:
			handle(ev)
		case <-b.done:
			// Drain any remaining critical events before exiting.
			for {
				select {
				case ev := <-b.critical:
					handle(ev)
				default:
					return
				}
			}
		case <-ctx.Done():
			for {
				select {
				case ev := <-b.critical:
					handle(ev)
				default:
					return
				}
			}
		}
	}
}

// Close signals the dispatcher to drain critical events and stop.
func (b *EventBus) Close() {
	if b == nil {
		return
	}
	if b.closed.CompareAndSwap(false, true) {
		close(b.done)
	}
	b.wg.Wait()
}

// LoopLogger adapts loop.Engine.Cfg.Log into typed EventBus events.
func (b *EventBus) LoopLogger() func(loop.Event) {
	return func(ev loop.Event) {
		switch ev.Kind {
		case "step":
			b.EmitCritical(UIEvent{
				Kind:   EvStep,
				Step:   ev.Step,
				Prompt: ev.Prompt,
				Gen:    ev.Gen,
				TPS:    ev.TPS,
				Sub:    ev.Sub,
			})
		case "tool":
			b.EmitCritical(UIEvent{
				Kind:   EvToolDone,
				ExecID: b.popExecID(ev.Tool, ev.Args),
				Tool:   ev.Tool,
				Args:   ev.Args,
				Out:    ev.Out,
				Result: ev.Result,
				Sub:    ev.Sub,
			})
		case "answer":
			b.EmitCritical(UIEvent{Kind: EvActivity, Text: "Preparing response..."})
			b.EmitCritical(UIEvent{
				Kind: EvAnswer,
				Text: ev.Text,
				Sub:  ev.Sub,
			})
		case "verdict":
			b.EmitCritical(UIEvent{
				Kind:    EvVerdict,
				Verdict: ev.Verdict,
				Sub:     ev.Sub,
			})
		case "user":
			b.EmitCritical(UIEvent{
				Kind: EvUser,
				Text: ev.Text,
			})
		case "note":
			b.EmitCritical(UIEvent{
				Kind: EvNote,
				Text: ev.Text,
				Sub:  ev.Sub,
			})
		}
	}
}

// ModelStreamer adapts model.Client.Stream to EventBus without exposing private chain-of-thought.
func (b *EventBus) ModelStreamer() func(think bool, text string) {
	var lastThink time.Time
	return func(think bool, text string) {
		if text == "" {
			return
		}
		if think {
			// Throttle thinking status updates; never expose raw chain-of-thought.
			if time.Since(lastThink) >= 400*time.Millisecond {
				lastThink = time.Now()
				b.EmitStream(UIEvent{Kind: EvLLMThinking})
			}
			return
		}
		b.EmitStream(UIEvent{Kind: EvLLMToken, Chunk: text})
	}
}

func (b *EventBus) pushExecID(tool, args, execID string) {
	b.execMu.Lock()
	defer b.execMu.Unlock()
	if b.activeExecs == nil {
		b.activeExecs = make(map[string][]string)
	}
	k := tool + "\x00" + args
	b.activeExecs[k] = append(b.activeExecs[k], execID)
}

func (b *EventBus) popExecID(tool, args string) string {
	b.execMu.Lock()
	defer b.execMu.Unlock()
	k := tool + "\x00" + args
	q := b.activeExecs[k]
	if len(q) == 0 {
		return ""
	}
	id := q[0]
	if len(q) == 1 {
		delete(b.activeExecs, k)
	} else {
		b.activeExecs[k] = q[1:]
	}
	return id
}

// LiveToolFactory returns a loop.Config.Live callback that streams incremental tool stdout/stderr
// associated with an execution ID and bounded line throttling.
func (b *EventBus) LiveToolFactory() func(c tools.Call) io.WriteCloser {
	return func(c tools.Call) io.WriteCloser {
		execID := b.NextExecID()
		b.pushExecID(c.Name, c.Args, execID)
		b.EmitCritical(UIEvent{Kind: EvActivity, Text: toolActivity(c.Name)})
		b.EmitCritical(UIEvent{
			Kind:   EvToolStart,
			ExecID: execID,
			Tool:   c.Name,
			Args:   c.Args,
		})
		return &liveToolWriter{
			bus:       b,
			execID:    execID,
			tool:      c.Name,
			lastFlush: time.Now(),
		}
	}
}

func toolActivity(name string) string {
	switch name {
	case "web_search", "web_research", "web_intel":
		return "Searching the web..."
	case "web_open":
		return "Reading public sources..."
	default:
		return "Running " + strings.ToLower(name) + "..."
	}
}

type liveToolWriter struct {
	bus       *EventBus
	execID    string
	tool      string
	mu        sync.Mutex
	buf       bytes.Buffer
	lastFlush time.Time
	closed    bool
}

const (
	maxLineBuf    = 4096
	flushInterval = 80 * time.Millisecond
)

func (w *liveToolWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || len(p) == 0 {
		return len(p), nil
	}

	n := len(p)
	for len(p) > 0 {
		idx := bytes.IndexByte(p, '\n')
		if idx < 0 {
			w.buf.Write(p)
			if w.buf.Len() > maxLineBuf {
				b := w.buf.Bytes()
				w.buf.Reset()
				w.buf.Write(b[len(b)-maxLineBuf:])
			}
			if time.Since(w.lastFlush) >= flushInterval && w.buf.Len() > 0 {
				w.flushLocked(false)
			}
			break
		}
		w.buf.Write(p[:idx])
		w.flushLocked(true)
		p = p[idx+1:]
	}
	return n, nil
}

func (w *liveToolWriter) flushLocked(newline bool) {
	s := w.buf.String()
	w.buf.Reset()
	w.lastFlush = time.Now()
	if s == "" && !newline {
		return
	}
	// Handle carriage-return progress bars cleanly by keeping the final segment.
	if i := bytes.LastIndexByte([]byte(s), '\r'); i >= 0 {
		s = s[i+1:]
	}
	w.bus.EmitStream(UIEvent{
		Kind:   EvToolChunk,
		ExecID: w.execID,
		Tool:   w.tool,
		Chunk:  s,
	})
}

func (w *liveToolWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.buf.Len() > 0 {
		w.flushLocked(true)
	}
	return nil
}
