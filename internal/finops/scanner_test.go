package finops

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type mockEC2 struct {
	addresses []ec2types.Address
	volumes   []ec2types.Volume
	instances []ec2types.Instance

	releasedEIPs     []string
	deletedVolumes   []string
	stoppedInstances []string
	deleteErr        map[string]error
}

func (m *mockEC2) DescribeAddresses(ctx context.Context, params *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	return &ec2.DescribeAddressesOutput{Addresses: m.addresses}, nil
}
func (m *mockEC2) DescribeVolumes(ctx context.Context, params *ec2.DescribeVolumesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	return &ec2.DescribeVolumesOutput{Volumes: m.volumes}, nil
}

func (m *mockEC2) DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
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
