package store

import (
	"testing"
	"time"
)

func TestCommandRunRoundTrip(t *testing.T) {
	st, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// A device to attach the run to.
	devID, _, err := st.CreateDevice("mac", "b8:27:eb:aa:bb:cc", false, "Raspberry Pi", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	runID, err := st.CreateCommandRun(devID, "uptime", "web")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCommandRun(runID, "ok", 0, "load average: 0.1"); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetCommandRun(runID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Command != "uptime" || got.Status != "ok" || got.Output != "load average: 0.1" {
		t.Errorf("round-trip mismatch: %+v", got)
	}

	list, err := st.ListCommandRuns(devID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("ListCommandRuns = %d, want 1", len(list))
	}
}

func TestCommandOutputCapped(t *testing.T) {
	st, _ := OpenMemory()
	defer st.Close()
	devID, _, _ := st.CreateDevice("mac", "aa:bb:cc:dd:ee:ff", false, "", time.Now())
	runID, _ := st.CreateCommandRun(devID, "yes", "cli")
	big := make([]byte, 300*1024)
	for i := range big {
		big[i] = 'x'
	}
	if err := st.FinishCommandRun(runID, "ok", 0, string(big)); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetCommandRun(runID)
	if len(got.Output) > 300*1024 {
		t.Errorf("output not capped: %d bytes", len(got.Output))
	}
}
