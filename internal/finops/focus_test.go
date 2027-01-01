package finops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectFocusCSV_SampleDataset(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "focus_sample.csv")
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("open focus sample: %v", err)
	}
	defer f.Close()

	cfg := Config{
		TargetEnv:    "dev",
		ProtectedEnv: "prod",
		ExemptTagKey: "opsguard:exempt",
	}
	rep, err := InspectFocusCSV(f, cfg)
	if err != nil {
		t.Fatalf("InspectFocusCSV error: %v", err)
	}

	if rep.ProtectedSkippedCount != 1 {
		t.Fatalf("expected 1 protected prod resource skipped, got %d", rep.ProtectedSkippedCount)
	}
	// Expect: i-0devidle1111 (zero consumed), vol-0unattached2222 (zero consumed), eks-dev-gpu-node (high-cost dev)
	if rep.TotalFindings != 3 {
		t.Fatalf("expected 3 findings, got %d (%+v)", rep.TotalFindings, rep.Findings)
	}
	if rep.EstimatedMonthlySavingsUSD < 251.0 || rep.EstimatedMonthlySavingsUSD > 252.0 {
		t.Fatalf("unexpected savings total: %.2f", rep.EstimatedMonthlySavingsUSD)
	}
	for _, finding := range rep.Findings {
		if finding.Evidence == "" || len(finding.NextSteps) != 2 {
			t.Errorf("finding %s missing evidence or next steps: %+v", finding.ResourceID, finding)
		}
	}
}

func TestInspectFocusCSV_MissingRequiredColumn(t *testing.T) {
	_, err := InspectFocusCSV(strings.NewReader("Foo,Bar\n1,2\n"), Config{})
	if err == nil {
		t.Fatal("expected error for missing required FOCUS columns")
	}
}
