package finops

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

var equal = strings.EqualFold

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type Engine struct {
	Client EC2API
	Config Config
}

func (engine *Engine) validateClient() error {
	if engine == nil || engine.Client == nil {
		return errors.New("finops engine or EC2 client is nil")
	}
	return nil
}

func (c Config) isProtected(tags map[string]string) bool {
	for key, value := range tags {
		if c.ProtectedEnv != "" &&
			(equal(key, "env") || equal(key, "Environment")) &&
			equal(value, c.ProtectedEnv) {
			return true
		}
		if c.ExemptTagKey != "" &&
			equal(key, c.ExemptTagKey) &&
			equal(value, "true") {
			return true
		}
	}
	return false
}

func (c Config) isTargetEnv(tags map[string]string) bool {
	if c.TargetEnv == "" {
		return false
	}
	for k, v := range tags {
		if (equal(k, "env") || equal(k, "Environment")) && equal(v, c.TargetEnv) {
			return true
		}
	}
	return false
}

func (engine *Engine) isProtected(tags map[string]string) bool {
	return engine.Config.isProtected(tags)
}

func (engine *Engine) isTargetEnv(tags map[string]string) bool {
	return engine.Config.isTargetEnv(tags)
}

func (engine *Engine) ScanUnassociatedEIPs(ctx context.Context) ([]Finding, int, error) {
	if err := engine.validateClient(); err != nil {
		return nil, 0, err
	}

	out, err := engine.Client.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{})
	if err != nil {
		return nil, 0, err
	}

	var findings []Finding
	protectedSkipped := 0

	for _, addr := range out.Addresses {
		allocID := strings.TrimSpace(aws.ToString(addr.AllocationId))
		if allocID == "" || aws.ToString(addr.AssociationId) != "" || aws.ToString(addr.NetworkInterfaceId) != "" {
			continue
		}
		addrTags := tagsToMap(addr.Tags)
		if engine.isProtected(addrTags) {
			protectedSkipped++
			continue
		}
		findings = append(findings, Finding{
			ResourceType: "eip",
			ResourceID:   allocID,
			Action:       "release_eip",
			Reason:       "Unassociated Elastic IP",
			Evidence:     fmt.Sprintf("eip %s has no association_id or network_interface_id", allocID),
			NextSteps: []string{
				fmt.Sprintf("aws ec2 describe-addresses --allocation-ids %s", shellQuote(allocID)),
				fmt.Sprintf("aws ec2 release-address --allocation-id %s --dry-run", shellQuote(allocID)),
			},
			EstimatedMonthlySavingsUSD: 3.65,
			Tags:                       addrTags,
		})
	}

	return findings, protectedSkipped, nil
}

func (engine *Engine) ScanUnattachedVolumes(ctx context.Context) ([]Finding, int, error) {
	if err := engine.validateClient(); err != nil {
		return nil, 0, err
	}

	var findings []Finding
	protectedSkipped := 0
	var nextToken *string

	for {
		out, err := engine.Client.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{
			NextToken: nextToken,
		})
		if err != nil {
			return nil, 0, err
		}

		for _, vol := range out.Volumes {
			volID := strings.TrimSpace(aws.ToString(vol.VolumeId))
			if volID == "" || vol.State != ec2types.VolumeStateAvailable || len(vol.Attachments) > 0 {
				continue
			}
			volTags := tagsToMap(vol.Tags)
			if engine.isProtected(volTags) {
				protectedSkipped++
				continue
			}
			sizeGiB := aws.ToInt32(vol.Size)
			findings = append(findings, Finding{
				ResourceType: "ebs",
				ResourceID:   volID,
				Action:       "delete_ebs",
				Reason:       "Unattached EBS volume",
				Evidence:     fmt.Sprintf("ebs %s state=available size=%dGiB attachments=0", volID, sizeGiB),
				NextSteps: []string{
					fmt.Sprintf("aws ec2 describe-volumes --volume-ids %s", shellQuote(volID)),
					fmt.Sprintf("aws ec2 describe-snapshots --filters Name=volume-id,Values=%s", shellQuote(volID)),
				},
				EstimatedMonthlySavingsUSD: float64(sizeGiB) * 0.08,
				Tags:                       volTags,
			})
		}

		if aws.ToString(out.NextToken) == "" {
			break
		}
		nextToken = out.NextToken
	}

	return findings, protectedSkipped, nil
}

func (engine *Engine) ScanIdleInstances(ctx context.Context) ([]Finding, int, error) {
	if err := engine.validateClient(); err != nil {
		return nil, 0, err
	}

	var findings []Finding
	protectedSkipped := 0
	var nextToken *string

	for {
		out, err := engine.Client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
			NextToken: nextToken,
		})
		if err != nil {
			return nil, 0, err
		}

		for _, res := range out.Reservations {
			for _, inst := range res.Instances {
				instID := strings.TrimSpace(aws.ToString(inst.InstanceId))
				if instID == "" || inst.State == nil || inst.State.Name != ec2types.InstanceStateNameRunning {
					continue
				}

				instTags := tagsToMap(inst.Tags)
				if engine.isProtected(instTags) {
					protectedSkipped++
					continue
				}

				if engine.isTargetEnv(instTags) {
					findings = append(findings, Finding{
						ResourceType: "ec2",
						ResourceID:   instID,
						Action:       "stop_ec2",
						Reason:       "Stop ec2",
						Evidence:     fmt.Sprintf("ec2 %s state=running env=%s", instID, engine.Config.TargetEnv),
						NextSteps: []string{
							fmt.Sprintf("aws ec2 describe-instances --instance-ids %s", shellQuote(instID)),
							fmt.Sprintf("aws ec2 stop-instances --instance-ids %s --dry-run", shellQuote(instID)),
						},
						EstimatedMonthlySavingsUSD: 6.13,
						Tags:                       instTags,
					})
				}
			}
		}

		if aws.ToString(out.NextToken) == "" {
			break
		}
		nextToken = out.NextToken
	}

	return findings, protectedSkipped, nil
}

func (engine *Engine) Inspect(ctx context.Context) (Report, error) {
	if err := engine.validateClient(); err != nil {
		return Report{}, err
	}

	eipFindings, eipSkipped, err := engine.ScanUnassociatedEIPs(ctx)
	if err != nil {
		return Report{}, err
	}

	ebsFindings, ebsSkipped, err := engine.ScanUnattachedVolumes(ctx)
	if err != nil {
		return Report{}, err
	}

	ec2Findings, ec2Skipped, err := engine.ScanIdleInstances(ctx)
	if err != nil {
		return Report{}, err
	}

	var allFindings []Finding
	allFindings = append(allFindings, eipFindings...)
	allFindings = append(allFindings, ebsFindings...)
	allFindings = append(allFindings, ec2Findings...)

	totalSavings := 0.0
	for _, f := range allFindings {
		totalSavings += f.EstimatedMonthlySavingsUSD
	}

	return Report{
		Findings:                   allFindings,
		TotalFindings:              len(allFindings),
		ProtectedSkippedCount:      eipSkipped + ebsSkipped + ec2Skipped,
		EstimatedMonthlySavingsUSD: math.Round(totalSavings*100) / 100,
	}, nil
}

func tagsToMap(tags []ec2types.Tag) map[string]string {
	tempMap := make(map[string]string, len(tags))
	for _, t := range tags {
		tempMap[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return tempMap
}
