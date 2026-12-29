package tools

import (
	"testing"
	"time"
)

func TestBox_TimeoutFor(t *testing.T) {
	b := Box{
		Timeout: 5 * time.Minute,
		ToolTimeouts: map[string]time.Duration{
			"nmap":       20 * time.Minute,
			"msfconsole": 15 * time.Minute,
		},
	}

	if got := b.TimeoutFor("nmap"); got != 20*time.Minute {
		t.Errorf("nmap: expected 20m, got %s", got)
	}
	if got := b.TimeoutFor("msfconsole"); got != 15*time.Minute {
		t.Errorf("msfconsole: expected 15m, got %s", got)
	}
	// Tool not in map → default
	if got := b.TimeoutFor("curl"); got != 5*time.Minute {
		t.Errorf("curl: expected 5m (default), got %s", got)
	}
	// Empty ToolTimeouts → default
	b2 := Box{Timeout: 3 * time.Minute}
	if got := b2.TimeoutFor("nmap"); got != 3*time.Minute {
		t.Errorf("nil map: expected 3m (default), got %s", got)
	}
}

func TestBox_TimeoutForZeroOverrideIgnored(t *testing.T) {
	b := Box{
		Timeout:      5 * time.Minute,
		ToolTimeouts: map[string]time.Duration{"nmap": 0},
	}
	// Zero override should fall back to default
	if got := b.TimeoutFor("nmap"); got != 5*time.Minute {
		t.Errorf("zero override should use default, got %s", got)
	}
}
