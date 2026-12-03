package finops

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

var equal = strings.EqualFold

type Engine struct {
	Client EC2API
	Config Config
}

func (engine *Engine) isProtected(tags map[string]string) bool {
	for key, value := range tags {
		if (equal(key, "env") || equal(key, "Environment")) && equal(value, engine.Config.ProtectedEnv) {
			return true
		}
		if equal(key, engine.Config.ExemptTagKey) && equal(value, "true") {
			return true
		}
	}
	return false
}

func (engine *Engine) ScanUnassociatedEIPs(ctx context.Context) ([]Finding, int, error) {

	out, err := engine.Client.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{})
	if err != nil {
		return nil, 0, err
	}

	var findings []Finding
	protectedSkipped := 0

	for _, addr := range out.Addresses {
		if addr.AssociationId != nil || addr.NetworkInterfaceId != nil {
			continue
		}
		addrTags := tagsToMap(addr.Tags)
		if engine.isProtected(addrTags) {
			protectedSkipped++
			continue
		}
		findings = append(findings, Finding{
			ResourceType:               "eip",
			ResourceID:                 aws.ToString(addr.AllocationId),
			Action:                     "release_eip",
			Reason:                     "Unassociated Elastic IP",
			EstimatedMonthlySavingsUSD: 3.65,
			Tags:                       addrTags,
		})
	}

	return findings, protectedSkipped, nil
}

func tagsToMap(tags []ec2types.Tag) map[string]string {
	tempMap := make(map[string]string, len(tags))
	for _, t := range tags {
		tempMap[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return tempMap
}
