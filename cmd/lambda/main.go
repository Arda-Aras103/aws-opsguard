package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-lambda-go/lambda"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/Arda-Aras103/aws-opsguard/internal/finops"
)

type Request struct {
	Mode     string           `json:"mode"`
	DryRun   *bool            `json:"dry_run"`
	Findings []finops.Finding `json:"findings"`
}

type Response struct {
	Mode    string                `json:"mode"`
	DryRun  bool                  `json:"dry_run"`
	Report  finops.Report         `json:"report,omitempty"`
	Results []finops.ActionResult `json:"results,omitempty"`
}

var newEngine = func(ctx context.Context) (*finops.Engine, error) {
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}

	return &finops.Engine{
		Client: ec2.NewFromConfig(awsCfg),
		Config: finops.Config{
			TargetEnv:    "dev",
			ProtectedEnv: "prod",
			ExemptTagKey: "opsguard:exempt",
		},
	}, nil
}

func handleRequest(ctx context.Context, req Request) (Response, error) {
	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}
	mode := req.Mode
	if mode == "" {
		mode = "inspect"
	}
	if mode != "inspect" && mode != "remediate" {
		return Response{}, fmt.Errorf("unsupported mode: %s", mode)
	}

	engine, err := newEngine(ctx)
	if err != nil {
		return Response{}, err
	}

	switch mode {
	case "remediate":
		// Always inspect live AWS state so caller-supplied tags/IDs can never bypass protection guardrails.
		report, err := engine.Inspect(ctx)
		if err != nil {
			return Response{}, fmt.Errorf("inspect: %w", err)
		}

		var results []finops.ActionResult
		if len(req.Findings) == 0 {
			results = engine.Remediate(ctx, report.Findings, dryRun)
		} else {
			liveByKey := make(map[string]finops.Finding, len(report.Findings))
			for _, f := range report.Findings {
				liveByKey[f.ResourceType+":"+f.ResourceID] = f
			}

			seen := make(map[string]struct{}, len(req.Findings))
			for _, requested := range req.Findings {
				id := strings.TrimSpace(requested.ResourceID)
				key := requested.ResourceType + ":" + id
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}

				live, ok := liveByKey[key]
				if !ok {
					results = append(results, finops.ActionResult{
						ResourceType: requested.ResourceType,
						ResourceID:   id,
						Action:       requested.Action,
						Status:       "skipped_protected",
						Message:      "resource not eligible in live AWS inspection (protected or not targetable)",
					})
					continue
				}
				results = append(results, engine.Remediate(ctx, []finops.Finding{live}, dryRun)...)
			}
		}
		return Response{
			Mode:    mode,
			DryRun:  dryRun,
			Report:  report,
			Results: results,
		}, nil
	case "inspect":
		report, err := engine.Inspect(ctx)
		if err != nil {
			return Response{}, fmt.Errorf("inspect: %w", err)
		}
		return Response{
			Mode:   mode,
			DryRun: dryRun,
			Report: report,
		}, nil
	default:
		return Response{}, fmt.Errorf("unsupported mode: %s", mode)
	}
}

func main() {
	lambda.Start(handleRequest)
}
