package finops

import (
	"context"
	"errors"
	"testing"
)

func TestRemediateDryRun(t *testing.T) {
	mock := &mockEC2{}
	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	findings := []Finding{
		{ResourceType: "eip", ResourceID: "eipalloc-1", Action: "release_eip"},
		{ResourceType: "ebs", ResourceID: "vol-1", Action: "delete_ebs"},
		{ResourceType: "ec2", ResourceID: "i-1", Action: "stop_ec2"},
	}

	results := engine.Remediate(context.Background(), findings, true)

	if len(mock.releasedEIPs) != 0 || len(mock.deletedVolumes) != 0 || len(mock.stoppedInstances) != 0 {
		t.Fatalf("dry-run modunda hicbir AWS degisikligi yapilmamaliydi")
	}
	if len(results) != 3 {
		t.Fatalf("3 sonuc bekleniyordu, gelen: %d", len(results))
	}
	for _, r := range results {
		if r.Status != "skipped_dry_run" {
			t.Fatalf("skipped_dry_run bekleniyordu, gelen: %s (%s)", r.Status, r.ResourceID)
		}
	}
}

func TestRemediateActiveProtectsProdAndContinuesOnError(t *testing.T) {
	mock := &mockEC2{
		deleteErr: map[string]error{
			"vol-denied": errors.New("AccessDeniedException: explicit deny"),
		},
	}
	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	findings := []Finding{
		{
			ResourceType: "eip",
			ResourceID:   "eipalloc-dev",
			Action:       "release_eip",
			Tags:         map[string]string{"env": "dev"},
		},
		{
			ResourceType: "ebs",
			ResourceID:   "vol-denied",
			Action:       "delete_ebs",
		},
		{
			ResourceType: "ec2",
			ResourceID:   "i-prod",
			Action:       "stop_ec2",
			Tags:         map[string]string{"env": "prod"},
		},
		{
			ResourceType: "ec2",
			ResourceID:   "i-dev",
			Action:       "stop_ec2",
			Tags:         map[string]string{"env": "dev"},
		},
	}

	results := engine.Remediate(context.Background(), findings, false)

	if len(results) != 4 {
		t.Fatalf("4 sonuc bekleniyordu, gelen: %d", len(results))
	}
	if results[0].Status != "remediated" || results[1].Status != "failed" ||
		results[2].Status != "skipped_protected" || results[3].Status != "remediated" {
		t.Fatalf("beklenmeyen sonuclar: %+v", results)
	}
	if len(mock.releasedEIPs) != 1 || mock.releasedEIPs[0] != "eipalloc-dev" {
		t.Fatalf("sadece eipalloc-dev silinmeliydi, gelen: %v", mock.releasedEIPs)
	}
	if len(mock.deletedVolumes) != 0 {
		t.Fatalf("vol-denied silinmemeliydi, gelen: %v", mock.deletedVolumes)
	}
	if len(mock.stoppedInstances) != 1 || mock.stoppedInstances[0] != "i-dev" {
		t.Fatalf("sadece i-dev durdurulmaliydi (i-prod korunmali), gelen: %v", mock.stoppedInstances)
	}
}

func TestRemediateUnsupportedResourceType(t *testing.T) {
	mock := &mockEC2{}
	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	findings := []Finding{
		{
			ResourceType: "rds",
			ResourceID:   "db-unused-1",
			Action:       "delete_rds",
			Tags:         map[string]string{"env": "dev"},
		},
	}

	results := engine.Remediate(context.Background(), findings, false)

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != "failed" {
		t.Fatalf("expected status failed, got %s", results[0].Status)
	}
	wantMsg := "unsupported resource type: rds"
	if results[0].Message != wantMsg {
		t.Fatalf("expected message %q, got %q", wantMsg, results[0].Message)
	}
	if len(mock.releasedEIPs) != 0 || len(mock.deletedVolumes) != 0 || len(mock.stoppedInstances) != 0 {
		t.Fatalf("expected no AWS calls for unsupported resource type")
	}
}

func TestRemediateEmptyResourceIDFailsSafely(t *testing.T) {
	mock := &mockEC2{}
	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	results := engine.Remediate(context.Background(), []Finding{
		{ResourceType: "ebs", ResourceID: "   ", Action: "delete_ebs"},
	}, false)

	if len(results) != 1 || results[0].Status != "failed" || results[0].Message != "empty resource_id" {
		t.Fatalf("expected failed empty resource_id result, got %+v", results)
	}
	if len(mock.deletedVolumes) != 0 {
		t.Fatalf("expected zero AWS mutation calls for blank resource id")
	}
}

func TestRemediateNilEngineAndNilClientGuard(t *testing.T) {
	findings := []Finding{{ResourceType: "eip", ResourceID: "eipalloc-1", Action: "release_eip"}}

	var nilEngine *Engine
	res := nilEngine.Remediate(context.Background(), findings, false)
	if len(res) != 1 || res[0].Status != "failed" {
		t.Fatalf("expected failed result for nil engine, got %+v", res)
	}

	nilClient := &Engine{Client: nil}
	res = nilClient.Remediate(context.Background(), findings, false)
	if len(res) != 1 || res[0].Status != "failed" {
		t.Fatalf("expected failed result for nil client, got %+v", res)
	}
}

func TestRemediateContextCancelledAndTrimmedResourceID(t *testing.T) {
	mock := &mockEC2{}
	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	// Trimmed ResourceID is passed to AWS SDK calls
	res := engine.Remediate(context.Background(), []Finding{
		{ResourceType: "eip", ResourceID: "  eipalloc-trim  ", Action: "release_eip"},
	}, false)
	if len(res) != 1 || res[0].Status != "remediated" {
		t.Fatalf("expected remediated result, got %+v", res)
	}
	if len(mock.releasedEIPs) != 1 || mock.releasedEIPs[0] != "eipalloc-trim" {
		t.Fatalf("expected trimmed AllocationId 'eipalloc-trim', got %q", mock.releasedEIPs)
	}

	// Cancelled context stops AWS calls and marks failed
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res = engine.Remediate(ctx, []Finding{
		{ResourceType: "ebs", ResourceID: "vol-cancel", Action: "delete_ebs"},
	}, false)
	if len(res) != 1 || res[0].Status != "failed" {
		t.Fatalf("expected failed result on cancelled ctx, got %+v", res)
	}
	if len(mock.deletedVolumes) != 0 {
		t.Fatalf("expected zero AWS calls when context is cancelled, got %v", mock.deletedVolumes)
	}
}
