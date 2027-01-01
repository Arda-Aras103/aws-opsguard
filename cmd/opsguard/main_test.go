package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/Arda-Aras103/aws-opsguard/internal/finops"
)

type mockCLIEc2 struct {
	addresses []ec2types.Address
	volumes   []ec2types.Volume
	instances []ec2types.Instance
	descErr   error

	releasedEIPs     []string
	deletedVolumes   []string
	stoppedInstances []string
}

func (m *mockCLIEc2) DescribeAddresses(ctx context.Context, params *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	if m.descErr != nil {
		return nil, m.descErr
	}
	return &ec2.DescribeAddressesOutput{Addresses: m.addresses}, nil
}

func (m *mockCLIEc2) DescribeVolumes(ctx context.Context, params *ec2.DescribeVolumesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	return &ec2.DescribeVolumesOutput{Volumes: m.volumes}, nil
}

func (m *mockCLIEc2) DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: m.instances}}}, nil
}

func (m *mockCLIEc2) ReleaseAddress(ctx context.Context, params *ec2.ReleaseAddressInput, optFns ...func(*ec2.Options)) (*ec2.ReleaseAddressOutput, error) {
	m.releasedEIPs = append(m.releasedEIPs, aws.ToString(params.AllocationId))
	return &ec2.ReleaseAddressOutput{}, nil
}

func (m *mockCLIEc2) DeleteVolume(ctx context.Context, params *ec2.DeleteVolumeInput, optFns ...func(*ec2.Options)) (*ec2.DeleteVolumeOutput, error) {
	m.deletedVolumes = append(m.deletedVolumes, aws.ToString(params.VolumeId))
	return &ec2.DeleteVolumeOutput{}, nil
}

func (m *mockCLIEc2) StopInstances(ctx context.Context, params *ec2.StopInstancesInput, optFns ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error) {
	m.stoppedInstances = append(m.stoppedInstances, params.InstanceIds...)
	return &ec2.StopInstancesOutput{}, nil
}

func TestRunDefaultDryRunTextOutput(t *testing.T) {
	mock := &mockCLIEc2{
		addresses: []ec2types.Address{
			{AllocationId: aws.String("eipalloc-dev")},
			{
				AllocationId: aws.String("eipalloc-prod"),
				Tags:         []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
			},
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

	var stdout, stderr bytes.Buffer
	factory := func(ctx context.Context, region string, cfg finops.Config) (*finops.Engine, string, error) {
		if region != "" {
			t.Fatalf("expected empty region flag override, got %q", region)
		}
		return &finops.Engine{Client: mock, Config: cfg}, defaultFallbackRegion, nil
	}

	if err := run(context.Background(), nil, &stdout, &stderr, factory); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := stdout.String()
	for _, want := range []string{
		"Region: eu-central-1 | Mode: dry-run",
		"Total findings: 3 | Protected skipped: 1",
		"evidence: eip eipalloc-dev",
		"next: aws ec2 describe-addresses --allocation-ids 'eipalloc-dev'",
		"next: aws ec2 describe-volumes --volume-ids 'vol-dev'",
		"next: aws ec2 describe-instances --instance-ids 'i-dev'",
		"skipped_dry_run",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected stdout to contain %q, got:\n%s", want, out)
		}
	}
	if len(mock.releasedEIPs) != 0 || len(mock.deletedVolumes) != 0 || len(mock.stoppedInstances) != 0 {
		t.Fatalf("dry-run must not mutate AWS resources")
	}
}

func TestRunApplyJSONAndCustomFlags(t *testing.T) {
	mock := &mockCLIEc2{
		addresses: []ec2types.Address{
			{AllocationId: aws.String("eipalloc-1")},
		},
		instances: []ec2types.Instance{
			{
				InstanceId: aws.String("i-staging"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("staging")}},
			},
			{
				InstanceId: aws.String("i-live"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("live")}},
			},
		},
	}

	var gotRegion string
	var gotCfg finops.Config
	factory := func(ctx context.Context, region string, cfg finops.Config) (*finops.Engine, string, error) {
		gotRegion = region
		gotCfg = cfg
		return &finops.Engine{Client: mock, Config: cfg}, region, nil
	}

	var stdout, stderr bytes.Buffer
	args := []string{
		"--apply",
		"--json",
		"--region=us-east-1",
		"--target-env=staging",
		"--protected-env=live",
		"--exempt-tag=custom:keep",
	}
	if err := run(context.Background(), args, &stdout, &stderr, factory); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if gotRegion != "us-east-1" || gotCfg.TargetEnv != "staging" || gotCfg.ProtectedEnv != "live" || gotCfg.ExemptTagKey != "custom:keep" {
		t.Fatalf("unexpected resolved flags: region=%q cfg=%+v", gotRegion, gotCfg)
	}

	var parsed cliOutput
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
	}
	if parsed.Region != "us-east-1" || parsed.DryRun {
		t.Fatalf("unexpected output metadata: %+v", parsed)
	}
	if parsed.Report.TotalFindings != 2 || parsed.Report.ProtectedSkippedCount != 1 {
		t.Fatalf("unexpected report: %+v", parsed.Report)
	}
	if len(mock.releasedEIPs) != 1 || len(mock.stoppedInstances) != 1 || mock.stoppedInstances[0] != "i-staging" {
		t.Fatalf("expected only eipalloc-1 and i-staging remediated, got eip=%v ec2=%v", mock.releasedEIPs, mock.stoppedInstances)
	}
}

func TestRunPropagatesErrors(t *testing.T) {
	t.Run("invalid flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), []string{"--nope"}, &stdout, &stderr, defaultEngineFactory)
		if err == nil {
			t.Fatalf("expected error on unknown flag")
		}
	})

	t.Run("factory error", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		factory := func(ctx context.Context, region string, cfg finops.Config) (*finops.Engine, string, error) {
			return nil, "", errors.New("boom config")
		}
		err := run(context.Background(), nil, &stdout, &stderr, factory)
		if err == nil || !strings.Contains(err.Error(), "boom config") {
			t.Fatalf("expected factory error, got %v", err)
		}
	})

	t.Run("inspect error", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		mock := &mockCLIEc2{descErr: errors.New("ec2 throttled")}
		factory := func(ctx context.Context, region string, cfg finops.Config) (*finops.Engine, string, error) {
			return &finops.Engine{Client: mock, Config: cfg}, "eu-central-1", nil
		}
		err := run(context.Background(), nil, &stdout, &stderr, factory)
		if err == nil || !strings.Contains(err.Error(), "ec2 throttled") {
			t.Fatalf("expected inspect error, got %v", err)
		}
	})
}

func TestRunFocusCSVMode(t *testing.T) {
	factoryCalled := false
	factory := func(ctx context.Context, region string, cfg finops.Config) (*finops.Engine, string, error) {
		factoryCalled = true
		return nil, "", errors.New("factory must not be called in --focus-csv mode")
	}

	var stdout, stderr bytes.Buffer
	args := []string{
		"--focus-csv=../../testdata/focus_sample.csv",
		"--apply", // must stay dry-run in offline FOCUS CSV mode
		"--json",
	}
	if err := run(context.Background(), args, &stdout, &stderr, factory); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if factoryCalled {
		t.Fatal("expected AWS engine factory not to be called for --focus-csv")
	}

	var parsed cliOutput
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
	}
	if parsed.Region != "focus-csv" || !parsed.DryRun {
		t.Fatalf("expected region=focus-csv and dry_run=true, got %+v", parsed)
	}
	if parsed.Report.TotalFindings != 3 || parsed.Report.ProtectedSkippedCount != 2 {
		t.Fatalf("unexpected focus report: %+v", parsed.Report)
	}
}
