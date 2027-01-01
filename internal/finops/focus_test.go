package finops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

	// 1 prod resource + 1 opsguard:exempt resource
	if rep.ProtectedSkippedCount != 2 {
		t.Fatalf("expected 2 protected/exempt resources skipped, got %d", rep.ProtectedSkippedCount)
	}
	// Expect: i-0devidle1111 (zero consumed), vol-0unattached2222 (zero consumed), eks-dev-gpu-node (high-cost dev)
	if rep.TotalFindings != 3 {
		t.Fatalf("expected 3 findings, got %d (%+v)", rep.TotalFindings, rep.Findings)
	}
	if rep.EstimatedMonthlySavingsUSD != 251.3 {
		t.Fatalf("unexpected savings total: %.2f (want 251.30)", rep.EstimatedMonthlySavingsUSD)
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

func TestInspectFocusCSV_ShellEscapingAndDynamicDate(t *testing.T) {
	csvData := strings.Join([]string{
		"ServiceName,ResourceId,RegionId,ChargeCategory,EffectiveCost,ConsumedQuantity,ConsumedUnit,Tags",
		`AmazonEC2,"i-bad'; rm -rf / #","eu-central-1; whoami",Usage,10.005,0,Hours,"{""env"":""dev""}"`,
		`AmazonEBS,vol-safe-1,us-east-1,Usage,20.005,0,GB-Month,"{""env"":""dev""}"`,
	}, "\n")

	rep, err := InspectFocusCSV(strings.NewReader(csvData), Config{
		TargetEnv:    "dev",
		ProtectedEnv: "prod",
		ExemptTagKey: "opsguard:exempt",
	})
	if err != nil {
		t.Fatalf("InspectFocusCSV error: %v", err)
	}
	if rep.TotalFindings != 2 {
		t.Fatalf("expected 2 findings, got %d", rep.TotalFindings)
	}
	if rep.EstimatedMonthlySavingsUSD != 30.01 {
		t.Fatalf("expected rounded savings 30.01, got %v", rep.EstimatedMonthlySavingsUSD)
	}

	// Malicious ResourceId must be single-quote escaped; invalid RegionId must omit --region
	f0 := rep.Findings[0]
	wantQuotedID := `'i-bad'\''; rm -rf / #'`
	if !strings.Contains(f0.NextSteps[0], wantQuotedID) {
		t.Errorf("expected shell-quoted ResourceId %s in NextSteps[0], got %q", wantQuotedID, f0.NextSteps[0])
	}
	if strings.Contains(f0.NextSteps[0], "--region") || strings.Contains(f0.NextSteps[1], "--region") {
		t.Errorf("expected invalid RegionId to omit --region flag, got %v", f0.NextSteps)
	}

	// Valid RegionId must be quoted and included; CE date must use current UTC month (not hardcoded 2027-01-01)
	f1 := rep.Findings[1]
	if !strings.Contains(f1.NextSteps[0], "--region 'us-east-1'") {
		t.Errorf("expected quoted valid region in NextSteps[0], got %q", f1.NextSteps[0])
	}
	now := time.Now().UTC()
	wantStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Format("2006-01-02")
	wantEnd := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1, 0).Format("2006-01-02")
	wantPeriod := "Start=" + wantStart + ",End=" + wantEnd
	if !strings.Contains(f1.NextSteps[1], wantPeriod) {
		t.Errorf("expected dynamic UTC time-period %q in NextSteps[1], got %q", wantPeriod, f1.NextSteps[1])
	}
}

func TestInspectFocusCSV_ProtectionCaseInsensitiveAndMalformedTagsFailClosed(t *testing.T) {
	csvData := strings.Join([]string{
		"ServiceName,ResourceId,RegionId,ChargeCategory,EffectiveCost,ConsumedQuantity,ConsumedUnit,Tags",
		`AmazonEC2,i-lower-env-prod,eu-central-1,Usage,100.00,0,Hours,"{""env"":""PROD""}"`,
		`AmazonEC2,i-lower-environment-prod,eu-central-1,Usage,100.00,0,Hours,"{""environment"":""prod""}"`,
		`AmazonEC2,i-upper-exempt,eu-central-1,Usage,100.00,0,Hours,"{""env"":""dev"",""OPSGUARD:EXEMPT"":""TRUE""}"`,
		`AmazonEC2,i-malformed-json,eu-central-1,Usage,100.00,0,Hours,"{not-valid-json"`,
		`AmazonEC2,i-dev-highcost,eu-central-1,Usage,75.00,10,Hours,"{""env"":""DEV""}"`,
	}, "\n")

	rep, err := InspectFocusCSV(strings.NewReader(csvData), Config{
		TargetEnv:    "dev",
		ProtectedEnv: "prod",
		ExemptTagKey: "opsguard:exempt",
	})
	if err != nil {
		t.Fatalf("InspectFocusCSV error: %v", err)
	}
	if rep.ProtectedSkippedCount != 4 {
		t.Fatalf("expected 4 skipped (env:PROD, environment:prod, OPSGUARD:EXEMPT:TRUE, malformed JSON), got %d", rep.ProtectedSkippedCount)
	}
	if rep.TotalFindings != 1 || rep.Findings[0].ResourceID != "i-dev-highcost" {
		t.Fatalf("expected only i-dev-highcost finding, got %+v", rep.Findings)
	}
}
