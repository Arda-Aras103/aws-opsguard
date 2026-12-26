package finops

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

func (engine *Engine) Remediate(ctx context.Context, findings []Finding, dryRun bool) []ActionResult {

	var results []ActionResult
	for _, fin := range findings {
		if engine.isProtected(fin.Tags) {
			results = append(results, ActionResult{
				ResourceType: fin.ResourceType, ResourceID: fin.ResourceID, Action: fin.Action,
				Status: "skipped_protected", Message: "protected resource",
			})
			continue
		}

		if strings.TrimSpace(fin.ResourceID) == "" {
			results = append(results, ActionResult{
				ResourceType: fin.ResourceType, ResourceID: fin.ResourceID, Action: fin.Action,
				Status: "failed", Message: "empty resource_id",
			})
			continue
		}

		if dryRun {
			results = append(results, ActionResult{
				ResourceType: fin.ResourceType, ResourceID: fin.ResourceID, Action: fin.Action,
				Status: "skipped_dry_run", Message: "dryRun",
			})
			continue
		}

		var err error
		switch fin.ResourceType {
		case "eip":
			_, err = engine.Client.ReleaseAddress(ctx, &ec2.ReleaseAddressInput{AllocationId: aws.String(fin.ResourceID)})
		case "ebs":
			_, err = engine.Client.DeleteVolume(ctx, &ec2.DeleteVolumeInput{VolumeId: aws.String(fin.ResourceID)})
		case "ec2":
			_, err = engine.Client.StopInstances(ctx, &ec2.StopInstancesInput{InstanceIds: []string{fin.ResourceID}})
		default:
			err = fmt.Errorf("unsupported resource type: %s", fin.ResourceType)
		}

		if err != nil {
			results = append(results, ActionResult{
				ResourceType: fin.ResourceType,
				ResourceID:   fin.ResourceID,
				Action:       fin.Action,
				Status:       "failed",
				Message:      err.Error(),
			})
			continue
		}

		results = append(results, ActionResult{
			ResourceType: fin.ResourceType,
			ResourceID:   fin.ResourceID,
			Action:       fin.Action,
			Status:       "remediated",
			Message:      "ok",
		})

	}
	return results
}
