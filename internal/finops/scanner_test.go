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
}

func (m *mockEC2) DescribeAddresses(ctx context.Context, params *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	return &ec2.DescribeAddressesOutput{Addresses: m.addresses}, nil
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
