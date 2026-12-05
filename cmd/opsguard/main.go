package main

import (
	"context"
	"fmt"
	"log"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/Arda-Aras103/aws-opsguard/internal/finops"
)

func main() {
	ctx := context.Background()

	// 1) AWS baglantisini yukle (bolge: eu-central-1)
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("eu-central-1"))
	if err != nil {
		log.Fatalf("aws config hatasi: %v", err)
	}

	// 2) Senin yazdigin Engine'e gercek EC2 istemcisini ver
	engine := &finops.Engine{
		Client: ec2.NewFromConfig(awsCfg),
		Config: finops.Config{
			TargetEnv:    "dev",
			ProtectedEnv: "prod",
			ExemptTagKey: "opsguard:exempt",
		},
	}

	// 3) Taramayi calistir ve sonucu ekrana bas
	report, err := engine.Inspect(ctx)
	if err != nil {
		log.Fatalf("tarama hatasi: %v", err)
	}

	fmt.Printf("Toplam bulgu: %d | Korunan: %d | Tahmini tasarruf: $%.2f/ay\n",
		report.TotalFindings, report.ProtectedSkippedCount, report.EstimatedMonthlySavingsUSD)

	for _, f := range report.Findings {
		fmt.Printf("- [%s] %s -> %s ($%.2f/ay)\n", f.ResourceType, f.ResourceID, f.Action, f.EstimatedMonthlySavingsUSD)
	}
}
