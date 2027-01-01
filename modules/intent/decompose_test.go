package intent

import (
	"testing"
	"time"
)

func TestDecomposeInvestigationAndCTF(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	inv := Classify("scan example.com for vulnerabilities", Context{})
	d := Decompose("scan example.com for vulnerabilities", inv, []string{"example.com"}, now)
	if len(d.Tasks) != 2 {
		t.Fatalf("got %d tasks, want 2", len(d.Tasks))
	}
	if d.Tasks[0].Engine != "recon" || d.Tasks[1].Engine != "web" {
		t.Fatalf("unexpected engines: %+v", d.Tasks)
	}
	if len(d.Tasks[1].Dependencies) != 1 || d.Tasks[1].Dependencies[0] != "task-1" {
		t.Fatalf("expected task-2 to depend on task-1: %+v", d.Tasks[1])
	}

	ctf := Classify("solve this ctf binary and find the flag", Context{})
	dc := Decompose("solve this ctf binary and find the flag", ctf, nil, now)
	if len(dc.Tasks) != 1 || dc.Tasks[0].Engine != "ctf" {
		t.Fatalf("expected single ctf task, got %+v", dc.Tasks)
	}
}
