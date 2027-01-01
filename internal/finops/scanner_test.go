package finops

import (
	"context"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type mockEC2 struct {
	addresses []ec2types.Address
	volumes   []ec2types.Volume
	instances []ec2types.Instance

	volumePages   map[string]*ec2.DescribeVolumesOutput
	instancePages map[string]*ec2.DescribeInstancesOutput
	volumeCalls   int
	instanceCalls int

	releasedEIPs     []string
	deletedVolumes   []string
	stoppedInstances []string
	deleteErr        map[string]error
}

func (m *mockEC2) DescribeAddresses(ctx context.Context, params *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	return &ec2.DescribeAddressesOutput{Addresses: m.addresses}, nil
}
func (m *mockEC2) DescribeVolumes(ctx context.Context, params *ec2.DescribeVolumesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	m.volumeCalls++
	if m.volumePages != nil {
		token := aws.ToString(params.NextToken)
		page, ok := m.volumePages[token]
		if !ok {
			return nil, fmt.Errorf("unexpected volumes NextToken: %q", token)
		}
		return page, nil
	}
	return &ec2.DescribeVolumesOutput{Volumes: m.volumes}, nil
}

func (m *mockEC2) DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	m.instanceCalls++
	if m.instancePages != nil {
		token := aws.ToString(params.NextToken)
		page, ok := m.instancePages[token]
		if !ok {
			return nil, fmt.Errorf("unexpected instances NextToken: %q", token)
		}
		return page, nil
	}
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: m.instances}}}, nil
}

func (m *mockEC2) ReleaseAddress(ctx context.Context, params *ec2.ReleaseAddressInput, optFns ...func(*ec2.Options)) (*ec2.ReleaseAddressOutput, error) {
	m.releasedEIPs = append(m.releasedEIPs, aws.ToString(params.AllocationId))
	return &ec2.ReleaseAddressOutput{}, nil
}

func (m *mockEC2) DeleteVolume(ctx context.Context, params *ec2.DeleteVolumeInput, optFns ...func(*ec2.Options)) (*ec2.DeleteVolumeOutput, error) {
	id := aws.ToString(params.VolumeId)
	if err, ok := m.deleteErr[id]; ok {
		return nil, err
	}
	m.deletedVolumes = append(m.deletedVolumes, id)
	return &ec2.DeleteVolumeOutput{}, nil
}

func (m *mockEC2) StopInstances(ctx context.Context, params *ec2.StopInstancesInput, optFns ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error) {
	m.stoppedInstances = append(m.stoppedInstances, params.InstanceIds...)
	return &ec2.StopInstancesOutput{}, nil
}

func TestScanUnassociatedEIPs(t *testing.T) {
	mock := &mockEC2{
		addresses: []ec2types.Address{
			{
				AllocationId: aws.String("eipalloc-dev"),
				Tags: []ec2types.Tag{
					{Key: aws.String("env"), Value: aws.String("dev")},
				},
			},
			{
				AllocationId:  aws.String("eipalloc-used"),
				AssociationId: aws.String("eipassoc-1"),
			},
			{
				AllocationId: aws.String("eipalloc-prod"),
				Tags: []ec2types.Tag{
					{Key: aws.String("env"), Value: aws.String("prod")},
				},
			},
		},
	}

	engine := &Engine{
		Client: mock,
		Config: Config{ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}
	findings, skipped, err := engine.ScanUnassociatedEIPs(context.Background())
	if err != nil {
		t.Fatalf("beklenmeyen hata: %v", err)
	}
	if len(findings) != 1 || findings[0].ResourceID != "eipalloc-dev" {
		t.Fatalf("sadece eipalloc-dev bekleniyordu, gelen: %+v", findings)
	}
	if skipped != 1 {
		t.Fatalf("1 korumali EIP atlanmaliydi, gelen: %d", skipped)
	}
}

func TestScanUnattachedVolumes(t *testing.T) {
	mock := &mockEC2{
		volumes: []ec2types.Volume{
			{
				VolumeId: aws.String("vol-dev"),
				State:    ec2types.VolumeStateAvailable,
				Size:     aws.Int32(20),
			},
			{
				VolumeId: aws.String("vol-used"),
				State:    ec2types.VolumeStateInUse,
				Size:     aws.Int32(30),
			},
			{
				VolumeId: aws.String("vol-exempt"),
				State:    ec2types.VolumeStateAvailable,
				Tags: []ec2types.Tag{
					{Key: aws.String("opsguard:exempt"), Value: aws.String("true")},
				},
			},
		},
	}

	engine := &Engine{
		Client: mock,
		Config: Config{ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}
	findings, skipped, err := engine.ScanUnattachedVolumes(context.Background())
	if err != nil {
		t.Fatalf("beklenmeyen hata: %v", err)
	}
	if len(findings) != 1 || findings[0].ResourceID != "vol-dev" {
		t.Fatalf("sadece vol-dev bekleniyordu, gelen: %+v", findings)
	}
	if skipped != 1 {
		t.Fatalf("1 korumali vol atlanmaliydi, gelen: %d", skipped)
	}
}

func TestScanIdleInstances(t *testing.T) {
	mock := &mockEC2{
		instances: []ec2types.Instance{
			{
				InstanceId: aws.String("i-dev"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags: []ec2types.Tag{
					{Key: aws.String("env"), Value: aws.String("dev")},
				},
			},
			{
				InstanceId: aws.String("i-stopped"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameStopped},
				Tags: []ec2types.Tag{
					{Key: aws.String("env"), Value: aws.String("dev")},
				},
			},
			{
				InstanceId: aws.String("i-prod"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags: []ec2types.Tag{
					{Key: aws.String("env"), Value: aws.String("prod")},
				},
			},
			{
				InstanceId: aws.String("i-untagged"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
			},
		},
	}

	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}
	findings, skipped, err := engine.ScanIdleInstances(context.Background())
	if err != nil {
		t.Fatalf("beklenmeyen hata: %v", err)
	}
	if len(findings) != 1 || findings[0].ResourceID != "i-dev" {
		t.Fatalf("sadece i-dev bekleniyordu, gelen: %+v", findings)
	}
	if skipped != 1 {
		t.Fatalf("1 korumali EC2 atlanmaliydi, gelen: %d", skipped)
	}
}

func TestInspect(t *testing.T) {
	mock := &mockEC2{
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

	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	report, err := engine.Inspect(context.Background())
	if err != nil {
		t.Fatalf("beklenmeyen hata: %v", err)
	}
	if report.TotalFindings != 3 {
		t.Fatalf("3 finding bekleniyordu, gelen: %d", report.TotalFindings)
	}
	if report.ProtectedSkippedCount != 1 {
		t.Fatalf("1 korumali atlanmaliydi, gelen: %d", report.ProtectedSkippedCount)
	}
	if report.EstimatedMonthlySavingsUSD != 11.38 {
		t.Fatalf("11.38 bekleniyordu, gelen: %.2f", report.EstimatedMonthlySavingsUSD)
	}
}

func TestScanUnattachedVolumesPagination(t *testing.T) {
	mock := &mockEC2{
		volumePages: map[string]*ec2.DescribeVolumesOutput{
			"": {
				Volumes: []ec2types.Volume{
					{
						VolumeId: aws.String("vol-page1-dev"),
						State:    ec2types.VolumeStateAvailable,
						Size:     aws.Int32(10),
					},
					{
						VolumeId: aws.String("vol-page1-prod"),
						State:    ec2types.VolumeStateAvailable,
						Size:     aws.Int32(50),
						Tags: []ec2types.Tag{
							{Key: aws.String("env"), Value: aws.String("prod")},
						},
					},
				},
				NextToken: aws.String("vol-token-2"),
			},
			"vol-token-2": {
				Volumes: []ec2types.Volume{
					{
						VolumeId: aws.String("vol-page2-dev"),
						State:    ec2types.VolumeStateAvailable,
						Size:     aws.Int32(25),
					},
					{
						VolumeId: aws.String("vol-page2-inuse"),
						State:    ec2types.VolumeStateInUse,
						Size:     aws.Int32(100),
					},
					{
						VolumeId: aws.String("vol-page2-exempt"),
						State:    ec2types.VolumeStateAvailable,
						Size:     aws.Int32(40),
						Tags: []ec2types.Tag{
							{Key: aws.String("opsguard:exempt"), Value: aws.String("true")},
						},
					},
				},
				NextToken: nil,
			},
		},
	}

	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	findings, skipped, err := engine.ScanUnattachedVolumes(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mock.volumeCalls != 2 {
		t.Fatalf("expected 2 DescribeVolumes calls, got %d", mock.volumeCalls)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings across pages, got %d: %+v", len(findings), findings)
	}
	if findings[0].ResourceID != "vol-page1-dev" || findings[1].ResourceID != "vol-page2-dev" {
		t.Fatalf("unexpected finding IDs: %+v", findings)
	}
	if skipped != 2 {
		t.Fatalf("expected 2 protected volumes skipped across pages, got %d", skipped)
	}
}

func TestScanIdleInstancesPagination(t *testing.T) {
	mock := &mockEC2{
		instancePages: map[string]*ec2.DescribeInstancesOutput{
			"": {
				Reservations: []ec2types.Reservation{
					{
						Instances: []ec2types.Instance{
							{
								InstanceId: aws.String("i-page1-dev"),
								State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
								Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
							},
							{
								InstanceId: aws.String("i-page1-prod"),
								State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
								Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
							},
						},
					},
				},
				NextToken: aws.String("inst-token-2"),
			},
			"inst-token-2": {
				Reservations: []ec2types.Reservation{
					{
						Instances: []ec2types.Instance{
							{
								InstanceId: aws.String("i-page2-dev"),
								State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
								Tags:       []ec2types.Tag{{Key: aws.String("Environment"), Value: aws.String("dev")}},
							},
							{
								InstanceId: aws.String("i-page2-stopped"),
								State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameStopped},
								Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
							},
							{
								InstanceId: aws.String("i-page2-exempt"),
								State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
								Tags: []ec2types.Tag{
									{Key: aws.String("env"), Value: aws.String("dev")},
									{Key: aws.String("opsguard:exempt"), Value: aws.String("true")},
								},
							},
						},
					},
				},
				NextToken: aws.String(""),
			},
		},
	}

	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	findings, skipped, err := engine.ScanIdleInstances(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mock.instanceCalls != 2 {
		t.Fatalf("expected 2 DescribeInstances calls, got %d", mock.instanceCalls)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings across pages, got %d: %+v", len(findings), findings)
	}
	if findings[0].ResourceID != "i-page1-dev" || findings[1].ResourceID != "i-page2-dev" {
		t.Fatalf("unexpected finding IDs: %+v", findings)
	}
	if skipped != 2 {
		t.Fatalf("expected 2 protected instances skipped across pages, got %d", skipped)
	}
}

func TestInspectAggregatesPaginatedPages(t *testing.T) {
	mock := &mockEC2{
		addresses: []ec2types.Address{
			{AllocationId: aws.String("eipalloc-dev")},
		},
		volumePages: map[string]*ec2.DescribeVolumesOutput{
			"": {
				Volumes: []ec2types.Volume{
					{VolumeId: aws.String("vol-p1"), State: ec2types.VolumeStateAvailable, Size: aws.Int32(10)},
				},
				NextToken: aws.String("v2"),
			},
			"v2": {
				Volumes: []ec2types.Volume{
					{VolumeId: aws.String("vol-p2"), State: ec2types.VolumeStateAvailable, Size: aws.Int32(20)},
					{
						VolumeId: aws.String("vol-p2-prod"),
						State:    ec2types.VolumeStateAvailable,
						Size:     aws.Int32(50),
						Tags:     []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
					},
				},
			},
		},
		instancePages: map[string]*ec2.DescribeInstancesOutput{
			"": {
				Reservations: []ec2types.Reservation{{
					Instances: []ec2types.Instance{
						{
							InstanceId: aws.String("i-p1"),
							State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
							Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
						},
					},
				}},
				NextToken: aws.String("i2"),
			},
			"i2": {
				Reservations: []ec2types.Reservation{{
					Instances: []ec2types.Instance{
						{
							InstanceId: aws.String("i-p2"),
							State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
							Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
						},
						{
							InstanceId: aws.String("i-p2-prod"),
							State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
							Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
						},
					},
				}},
			},
		},
	}

	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	report, err := engine.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.TotalFindings != 5 {
		t.Fatalf("expected 5 total findings, got %d", report.TotalFindings)
	}
	if report.ProtectedSkippedCount != 2 {
		t.Fatalf("expected 2 protected skipped, got %d", report.ProtectedSkippedCount)
	}
	// 3.65 (eip) + 0.80 (vol-p1) + 1.60 (vol-p2) + 6.13 (i-p1) + 6.13 (i-p2) = 18.31
	if report.EstimatedMonthlySavingsUSD != 18.31 {
		t.Fatalf("expected 18.31 estimated monthly savings, got %.2f", report.EstimatedMonthlySavingsUSD)
	}
}

func TestEmptyConfigAndBlankResourceIDsAreHandledSafely(t *testing.T) {
	mock := &mockEC2{
		addresses: []ec2types.Address{
			{AllocationId: aws.String("")},
			{
				AllocationId: aws.String("eipalloc-empty-env-tag"),
				Tags:         []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("")}},
			},
		},
		volumes: []ec2types.Volume{
			{VolumeId: aws.String("   "), State: ec2types.VolumeStateAvailable, Size: aws.Int32(10)},
		},
		instances: []ec2types.Instance{
			{
				InstanceId: aws.String(""),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("")}},
			},
			{
				InstanceId: aws.String("i-empty-env-tag"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("")}},
			},
		},
	}

	engine := &Engine{
		Client: mock,
		Config: Config{},
	}

	report, err := engine.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.TotalFindings != 1 || report.Findings[0].ResourceID != "eipalloc-empty-env-tag" {
		t.Fatalf("expected only eipalloc-empty-env-tag, got %+v", report.Findings)
	}
	if report.ProtectedSkippedCount != 0 {
		t.Fatalf("empty ProtectedEnv/ExemptTagKey must not match blank tags, got skipped=%d", report.ProtectedSkippedCount)
	}
}

func TestScannerNilEngineAndNilClientGuard(t *testing.T) {
	var nilEngine *Engine
	if _, err := nilEngine.Inspect(context.Background()); err == nil {
		t.Fatal("expected error for nil engine Inspect")
	}
	if _, _, err := nilEngine.ScanUnassociatedEIPs(context.Background()); err == nil {
		t.Fatal("expected error for nil engine ScanUnassociatedEIPs")
	}

	nilClientEngine := &Engine{Client: nil}
	if _, err := nilClientEngine.Inspect(context.Background()); err == nil {
		t.Fatal("expected error for nil client Inspect")
	}
	if _, _, err := nilClientEngine.ScanUnattachedVolumes(context.Background()); err == nil {
		t.Fatal("expected error for nil client ScanUnattachedVolumes")
	}
	if _, _, err := nilClientEngine.ScanIdleInstances(context.Background()); err == nil {
		t.Fatal("expected error for nil client ScanIdleInstances")
	}
}

func TestScannerNextStepsShellQuoted(t *testing.T) {
	mock := &mockEC2{
		addresses: []ec2types.Address{
			{AllocationId: aws.String("eipalloc-1; echo pwn")},
		},
		volumes: []ec2types.Volume{
			{VolumeId: aws.String("vol-1'bad"), State: ec2types.VolumeStateAvailable, Size: aws.Int32(10)},
		},
		instances: []ec2types.Instance{
			{
				InstanceId: aws.String("i-1 $(id)"),
				State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
				Tags:       []ec2types.Tag{{Key: aws.String("env"), Value: aws.String("dev")}},
			},
		},
	}

	engine := &Engine{
		Client: mock,
		Config: Config{TargetEnv: "dev", ProtectedEnv: "prod", ExemptTagKey: "opsguard:exempt"},
	}

	rep, err := engine.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rep.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(rep.Findings))
	}
	if rep.Findings[0].NextSteps[0] != "aws ec2 describe-addresses --allocation-ids 'eipalloc-1; echo pwn'" {
		t.Errorf("unexpected EIP NextSteps[0]: %q", rep.Findings[0].NextSteps[0])
	}
	if rep.Findings[1].NextSteps[0] != "aws ec2 describe-volumes --volume-ids 'vol-1'\\''bad'" {
		t.Errorf("unexpected EBS NextSteps[0]: %q", rep.Findings[1].NextSteps[0])
	}
	if rep.Findings[2].NextSteps[0] != "aws ec2 describe-instances --instance-ids 'i-1 $(id)'" {
		t.Errorf("unexpected EC2 NextSteps[0]: %q", rep.Findings[2].NextSteps[0])
	}
}
