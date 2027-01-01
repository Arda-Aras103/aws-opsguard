package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/Arda-Aras103/aws-opsguard/internal/finops"
)

const defaultFallbackRegion = "eu-central-1"

type cliOutput struct {
	Region  string                `json:"region"`
	DryRun  bool                  `json:"dry_run"`
	Report  finops.Report         `json:"report"`
	Results []finops.ActionResult `json:"results"`
}

type engineFactory func(ctx context.Context, region string, cfg finops.Config) (*finops.Engine, string, error)

func defaultEngineFactory(ctx context.Context, region string, cfg finops.Config) (*finops.Engine, string, error) {
	var loadOpts []func(*awsconfig.LoadOptions) error
	if region != "" {
		loadOpts = append(loadOpts, awsconfig.WithRegion(region))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, "", fmt.Errorf("load aws config: %w", err)
	}
	if awsCfg.Region == "" {
		awsCfg.Region = defaultFallbackRegion
	}

	return &finops.Engine{
		Client: ec2.NewFromConfig(awsCfg),
		Config: cfg,
	}, awsCfg.Region, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, factory engineFactory) error {
	fs := flag.NewFlagSet("opsguard", flag.ContinueOnError)
	fs.SetOutput(stderr)

	apply := fs.Bool("apply", false, "Apply remediation actions (default: dry-run)")
	region := fs.String("region", "", "AWS region override (defaults to AWS config/env, fallback eu-central-1)")
	targetEnv := fs.String("target-env", "dev", "Environment tag value targeted for idle EC2 stop")
	protectedEnv := fs.String("protected-env", "prod", "Environment tag value always skipped")
	exemptTag := fs.String("exempt-tag", "opsguard:exempt", "Tag key that exempts resources when set to true")
	focusCSV := fs.String("focus-csv", "", "Analyze an offline FinOps FOCUS v1.0 billing CSV instead of live AWS API")
	jsonOut := fs.Bool("json", false, "Emit report and remediation results as JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := finops.Config{
		TargetEnv:    *targetEnv,
		ProtectedEnv: *protectedEnv,
		ExemptTagKey: *exemptTag,
	}

	var (
		report         finops.Report
		results        []finops.ActionResult
		resolvedRegion string
		dryRun         = !*apply
	)

	if *focusCSV != "" {
		f, err := os.Open(*focusCSV)
		if err != nil {
			return fmt.Errorf("open focus csv: %w", err)
		}
		defer f.Close()
		report, err = finops.InspectFocusCSV(f, cfg)
		if err != nil {
			return fmt.Errorf("inspect focus csv failed: %w", err)
		}
		resolvedRegion = "focus-csv"
		dryRun = true
	} else {
		engine, reg, err := factory(ctx, *region, cfg)
		if err != nil {
			return err
		}
		resolvedRegion = reg

		report, err = engine.Inspect(ctx)
		if err != nil {
			return fmt.Errorf("inspect failed: %w", err)
		}
		results = engine.Remediate(ctx, report.Findings, dryRun)
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(cliOutput{
			Region:  resolvedRegion,
			DryRun:  dryRun,
			Report:  report,
			Results: results,
		})
	}

	fmt.Fprintf(stdout, "Region: %s | Mode: %s\n", resolvedRegion, modeLabel(dryRun))
	fmt.Fprintf(stdout, "Total findings: %d | Protected skipped: %d | Estimated savings: $%.2f/month\n",
		report.TotalFindings, report.ProtectedSkippedCount, report.EstimatedMonthlySavingsUSD)

	for _, f := range report.Findings {
		fmt.Fprintf(stdout, "- [%s] %s -> %s ($%.2f/month)\n",
			f.ResourceType, f.ResourceID, f.Action, f.EstimatedMonthlySavingsUSD)
		if f.Evidence != "" {
			fmt.Fprintf(stdout, "    evidence: %s\n", f.Evidence)
		}
		for _, step := range f.NextSteps {
			fmt.Fprintf(stdout, "    next: %s\n", step)
		}
	}
	for _, r := range results {
		fmt.Fprintf(stdout, "=> [%s] %s -> %s (%s)\n", r.ResourceType, r.ResourceID, r.Status, r.Message)
	}

	return nil
}

func modeLabel(dryRun bool) string {
	if dryRun {
		return "dry-run"
	}
	return "apply"
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, defaultEngineFactory); err != nil {
		fmt.Fprintf(os.Stderr, "opsguard: %v\n", err)
		os.Exit(1)
	}
}
