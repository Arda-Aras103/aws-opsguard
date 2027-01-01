package main

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/Arda-Aras103/aws-opsguard/internal/finops"
)

type mockLambdaEC2 struct {
	addresses []ec2types.Address
	volumes   []ec2types.Volume
	instances []ec2types.Instance

	releasedEIPs     []string
	deletedVolumes   []string
	stoppedInstances []string
}

func (m *mockLambdaEC2) DescribeAddresses(ctx context.Context, params *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	return &ec2.DescribeAddressesOutput{Addresses: m.addresses}, nil
}

func (m *mockLambdaEC2) DescribeVolumes(ctx context.Context, params *ec2.DescribeVolumesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	return &ec2.DescribeVolumesOutput{Volumes: m.volumes}, nil
}

func (m *mockLambdaEC2) DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: m.instances}}}, nil
}

func (m *mockLambdaEC2) ReleaseAddress(ctx context.Context, params *ec2.ReleaseAddressInput, optFns ...func(*ec2.Options)) (*ec2.ReleaseAddressOutput, error) {
	m.releasedEIPs = append(m.releasedEIPs, aws.ToString(params.AllocationId))
	return &ec2.ReleaseAddressOutput{}, nil
}

func (m *mockLambdaEC2) DeleteVolume(ctx context.Context, params *ec2.DeleteVolumeInput, optFns ...func(*ec2.Options)) (*ec2.DeleteVolumeOutput, error) {
	m.deletedVolumes = append(m.deletedVolumes, aws.ToString(params.VolumeId))
	return &ec2.DeleteVolumeOutput{}, nil
}

func (m *mockLambdaEC2) StopInstances(ctx context.Context, params *ec2.StopInstancesInput, optFns ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error) {
	m.stoppedInstances = append(m.stoppedInstances, params.InstanceIds...)
	return &ec2.StopInstancesOutput{}, nil
}

func withMockEngine(t *testing.T, mock finops.EC2API) {
	t.Helper()
	orig := newEngine
	newEngine = func(ctx context.Context) (*finops.Engine, error) {
		return &finops.Engine{
			Client: mock,
			Config: finops.Config{
				TargetEnv:    "dev",
				ProtectedEnv: "prod",
				ExemptTagKey: "opsguard:exempt",
			},
		}, nil
	}
	t.Cleanup(func() {
		newEngine = orig
	})
}

func TestHandleRequestInspectMode(t *testing.T) {
	mock := &mockLambdaEC2{
		addresses: []ec2types.Address{
			{AllocationId: aws.String("eipalloc-dev")},
			{
				AllocationId: aws.String("eipalloc-prod"),
				Tags:         []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
			},
		},
		volumes: []ec2types.Volume{
			{VolumeId: aws.String("vol-dev"), State: ec2types.VolumeStateAvailable, Size: aws.Int32(20)},
		},
		instances: []ec2types.Instance{
			{
				InstanceId: aws.String("i-dev"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
			},
		},
	}
	withMockEngine(t, mock)

	for _, modeInput := range []string{"inspect", ""} {
		resp, err := handleRequest(context.Background(), Request{Mode: modeInput})
		if err != nil {
			t.Fatalf("mode=%q unexpected error: %v", modeInput, err)
		}
		if resp.Mode != "inspect" {
			t.Fatalf("mode=%q expected resp.Mode=inspect, got %q", modeInput, resp.Mode)
		}
		if !resp.DryRun {
			t.Fatalf("mode=%q expected default DryRun=true", modeInput)
		}
		if resp.Report.TotalFindings != 3 {
			t.Fatalf("mode=%q expected 3 findings, got %d", modeInput, resp.Report.TotalFindings)
		}
		if resp.Report.ProtectedSkippedCount != 1 {
			t.Fatalf("mode=%q expected 1 protected skipped, got %d", modeInput, resp.Report.ProtectedSkippedCount)
		}
		if len(resp.Results) != 0 {
			t.Fatalf("mode=%q expected no remediation results in inspect mode, got %+v", modeInput, resp.Results)
		}
	}

	if len(mock.releasedEIPs) != 0 || len(mock.deletedVolumes) != 0 || len(mock.stoppedInstances) != 0 {
		t.Fatalf("expected zero AWS mutation calls in inspect mode")
	}
}

func TestHandleRequestRemediateDefaultDryRun(t *testing.T) {
	mock := &mockLambdaEC2{
		addresses: []ec2types.Address{
			{AllocationId: aws.String("eipalloc-dev")},
		},
		volumes: []ec2types.Volume{
			{VolumeId: aws.String("vol-dev"), State: ec2types.VolumeStateAvailable, Size: aws.Int32(10)},
		},
		instances: []ec2types.Instance{
			{
				InstanceId: aws.String("i-dev"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
			},
		},
	}
	withMockEngine(t, mock)

	resp, err := handleRequest(context.Background(), Request{
		Mode:   "remediate",
		DryRun: nil,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Mode != "remediate" {
		t.Fatalf("expected mode remediate, got %q", resp.Mode)
	}
	if !resp.DryRun {
		t.Fatalf("expected nil DryRun to default to true")
	}
	if resp.Report.TotalFindings != 3 {
		t.Fatalf("expected 3 findings from inspect, got %d", resp.Report.TotalFindings)
	}
	if len(resp.Results) != 3 {
		t.Fatalf("expected 3 remediation results, got %d", len(resp.Results))
	}
	for _, r := range resp.Results {
		if r.Status != "skipped_dry_run" {
			t.Fatalf("expected skipped_dry_run for %s, got %q", r.ResourceID, r.Status)
		}
	}
	if len(mock.releasedEIPs) != 0 || len(mock.deletedVolumes) != 0 || len(mock.stoppedInstances) != 0 {
		t.Fatalf("expected no AWS mutations when DryRun defaults to true")
	}
}

func TestHandleRequestRemediateActiveProtectsProd(t *testing.T) {
	mock := &mockLambdaEC2{
		addresses: []ec2types.Address{
			{
				AllocationId: aws.String("eipalloc-dev"),
				Tags:         []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
			},
		},
		volumes: []ec2types.Volume{
			{
				VolumeId: aws.String("vol-prod"),
				State:    ec2types.VolumeStateAvailable,
				Size:     aws.Int32(50),
				Tags:     []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
			},
		},
		instances: []ec2types.Instance{
			{
				InstanceId: aws.String("i-prod"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
			},
			{
				InstanceId: aws.String("i-dev"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
			},
		},
	}
	withMockEngine(t, mock)

	dryRun := false
	resp, err := handleRequest(context.Background(), Request{
		Mode:   "remediate",
		DryRun: &dryRun,
		Findings: []finops.Finding{
			{
				ResourceType: "eip",
				ResourceID:   "eipalloc-dev",
				Action:       "release_eip",
				Tags:         map[string]string{"env": "dev"},
			},
			{
				ResourceType: "ebs",
				ResourceID:   "vol-prod",
				Action:       "delete_ebs",
				Tags:         map[string]string{"env": "prod"},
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
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Mode != "remediate" {
		t.Fatalf("expected mode remediate, got %q", resp.Mode)
	}
	if resp.DryRun {
		t.Fatalf("expected DryRun=false")
	}
	if len(resp.Results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(resp.Results))
	}

	wantStatuses := []string{"remediated", "skipped_protected", "skipped_protected", "remediated"}
	for i, want := range wantStatuses {
		if resp.Results[i].Status != want {
			t.Fatalf("result[%d] (%s): expected status %q, got %q", i, resp.Results[i].ResourceID, want, resp.Results[i].Status)
		}
	}

	if len(mock.releasedEIPs) != 1 || mock.releasedEIPs[0] != "eipalloc-dev" {
		t.Fatalf("expected only eipalloc-dev released, got %v", mock.releasedEIPs)
	}
	if len(mock.deletedVolumes) != 0 {
		t.Fatalf("expected prod volume not deleted, got %v", mock.deletedVolumes)
	}
	if len(mock.stoppedInstances) != 1 || mock.stoppedInstances[0] != "i-dev" {
		t.Fatalf("expected only i-dev stopped (i-prod must remain protected), got %v", mock.stoppedInstances)
	}
}

func TestHandleRequestRemediateRejectsForgedProdTags(t *testing.T) {
	mock := &mockLambdaEC2{
		volumes: []ec2types.Volume{
			{
				VolumeId: aws.String("vol-prod-real"),
				State:    ec2types.VolumeStateAvailable,
				Size:     aws.Int32(100),
				Tags:     []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
			},
		},
		instances: []ec2types.Instance{
			{
				InstanceId: aws.String("i-prod-real"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
			},
		},
	}
	withMockEngine(t, mock)

	dryRun := false
	resp, err := handleRequest(context.Background(), Request{
		Mode:   "remediate",
		DryRun: &dryRun,
		Findings: []finops.Finding{
			// Caller strips tags in request payload attempting to bypass prod guardrail
			{ResourceType: "ebs", ResourceID: "vol-prod-real", Action: "delete_ebs", Tags: map[string]string{}},
			{ResourceType: "ec2", ResourceID: "i-prod-real", Action: "stop_ec2", Tags: map[string]string{"env": "dev"}},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, r := range resp.Results {
		if r.Status != "skipped_protected" {
			t.Fatalf("expected skipped_protected for forged prod resource %s, got %q", r.ResourceID, r.Status)
		}
	}
	if len(mock.deletedVolumes) != 0 || len(mock.stoppedInstances) != 0 {
		t.Fatalf("expected zero mutations on prod resources despite forged tags")
	}
}

func TestHandleRequestUnknownMode(t *testing.T) {
	called := false
	orig := newEngine
	newEngine = func(ctx context.Context) (*finops.Engine, error) {
		called = true
		return nil, nil
	}
	t.Cleanup(func() {
		newEngine = orig
	})

	_, err := handleRequest(context.Background(), Request{Mode: "destroy"})
	if err == nil {
		t.Fatalf("expected error for unknown mode, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported mode: destroy") {
		t.Fatalf("expected unsupported mode error, got: %v", err)
	}
	if called {
		t.Fatalf("expected engine not to be initialized for unsupported mode")
	}
}

func TestHandleRequestRemediateDeduplicatesFindings(t *testing.T) {
	mock := &mockLambdaEC2{
		addresses: []ec2types.Address{
			{AllocationId: aws.String("eipalloc-dup")},
		},
	}
	withMockEngine(t, mock)

	dryRun := false
	resp, err := handleRequest(context.Background(), Request{
		Mode:   "remediate",
		DryRun: &dryRun,
		Findings: []finops.Finding{
			{ResourceType: "eip", ResourceID: "eipalloc-dup", Action: "release_eip"},
			{ResourceType: "eip", ResourceID: "eipalloc-dup", Action: "release_eip"},
			{ResourceType: "eip", ResourceID: "  eipalloc-dup  ", Action: "release_eip"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 deduplicated result, got %d: %+v", len(resp.Results), resp.Results)
	}
	if len(mock.releasedEIPs) != 1 || mock.releasedEIPs[0] != "eipalloc-dup" {
		t.Fatalf("expected ReleaseAddress called once for eipalloc-dup, got %v", mock.releasedEIPs)
	}
}
