package remoteexec

import (
	"context"
	"testing"
	"time"
)

func TestPresetsNonEmpty(t *testing.T) {
	if len(Presets) == 0 {
		t.Fatal("no presets defined")
	}
	for _, p := range Presets {
		if p.Label == "" || p.Cmd == "" {
			t.Errorf("preset with empty field: %+v", p)
		}
	}
}

// TestRunUnreachable confirms a dial failure yields status "error", not a
// panic or hang, within the connect timeout.
func TestRunUnreachable(t *testing.T) {
	dir := t.TempDir()
	// 203.0.113.0/24 is TEST-NET-3 (RFC 5737) — guaranteed unroutable.
	start := time.Now()
	res := Run(context.Background(), dir, "203.0.113.1", 22, "nobody", "uptime", 3*time.Second)
	if res.Status != "error" {
		t.Errorf("status = %q, want error", res.Status)
	}
	if res.ExitCode != -1 {
		t.Errorf("exit = %d, want -1", res.ExitCode)
	}
	if time.Since(start) > 20*time.Second {
		t.Errorf("took too long: %s", time.Since(start))
	}
}
