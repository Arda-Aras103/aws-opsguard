package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/Arda-Aras103/aws-opsguard/internal/finops"
)

func main() {
	apply := flag.Bool("apply", false, "Apply remediation actions (default: dry-run)")
	flag.Parse()
	ctx := context.Background()

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("eu-central-1"))
	if err != nil {
		log.Fatalf("load aws config: %v", err)
	}

	engine := &finops.Engine{
		Client: ec2.NewFromConfig(awsCfg),
		Config: finops.Config{
			TargetEnv:    "dev",
			ProtectedEnv: "prod",
			ExemptTagKey: "opsguard:exempt",
		},
	}

	report, err := engine.Inspect(ctx)
	if err != nil {
		log.Fatalf("inspect failed: %v", err)
	}

	fmt.Printf("Total findings: %d | Protected skipped: %d | Estimated savings: $%.2f/month\n",
		report.TotalFindings, report.ProtectedSkippedCount, report.EstimatedMonthlySavingsUSD)

	for _, f := range report.Findings {
		fmt.Printf("- [%s] %s -> %s ($%.2f/month)\n", f.ResourceType, f.ResourceID, f.Action, f.EstimatedMonthlySavingsUSD)
	}
	dryRun := !*apply
	results := engine.Remediate(ctx, report.Findings, dryRun)
	for _, r := range results {
		fmt.Printf("=> [%s] %s -> %s (%s)\n", r.ResourceType, r.ResourceID, r.Status, r.Message)
	}
}
