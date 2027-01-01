package finops

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const defaultFocusHighCostThresholdUSD = 50.0

var validRegionRe = regexp.MustCompile(`^[a-z0-9-]+$`)

// InspectFocusCSV parses a FinOps FOCUS v1.0+ billing CSV stream and emits FinOps findings
// without making live AWS API calls.
func InspectFocusCSV(r io.Reader, cfg Config) (Report, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1

	headers, err := cr.Read()
	if err != nil {
		return Report{}, fmt.Errorf("read focus header: %w", err)
	}
	colIdx := make(map[string]int, len(headers))
	for i, h := range headers {
		colIdx[strings.TrimSpace(h)] = i
	}
	for _, req := range []string{"ServiceName", "ResourceId", "ChargeCategory", "EffectiveCost"} {
		if _, ok := colIdx[req]; !ok {
			return Report{}, fmt.Errorf("missing required FOCUS column %q", req)
		}
	}

	now := time.Now().UTC()
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	nextMonthStart := monthStart.AddDate(0, 1, 0)
	ceTimePeriod := fmt.Sprintf("Start=%s,End=%s", monthStart.Format("2006-01-02"), nextMonthStart.Format("2006-01-02"))

	var report Report
	rowNum := 1
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Report{}, fmt.Errorf("read focus row %d: %w", rowNum+1, err)
		}
		rowNum++

		get := func(name string) string {
			idx, ok := colIdx[name]
			if !ok || idx >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[idx])
		}

		if !strings.EqualFold(get("ChargeCategory"), "Usage") {
			continue
		}

		cost, err := strconv.ParseFloat(get("EffectiveCost"), 64)
		if err != nil || cost <= 0 {
			continue
		}
		consumed, _ := strconv.ParseFloat(get("ConsumedQuantity"), 64)

		tags := map[string]string{}
		if rawTags := get("Tags"); rawTags != "" {
			if err := json.Unmarshal([]byte(rawTags), &tags); err != nil {
				// Fail-closed on malformed Tags JSON so protected/exempt resources are never misclassified.
				report.ProtectedSkippedCount++
				continue
			}
		}

		if cfg.isProtected(tags) {
			report.ProtectedSkippedCount++
			continue
		}

		service := get("ServiceName")
		resourceID := get("ResourceId")
		region := get("RegionId")
		unit := get("ConsumedUnit")

		var reason string
		if consumed == 0 {
			reason = fmt.Sprintf("zero consumed quantity (%s) with positive effective cost", unit)
		} else if cfg.isTargetEnv(tags) && cost >= defaultFocusHighCostThresholdUSD {
			reason = fmt.Sprintf("high-cost %s resource ($%.2f >= $%.2f threshold)", cfg.TargetEnv, cost, defaultFocusHighCostThresholdUSD)
		} else {
			continue
		}

		regionFlag := ""
		if region != "" && validRegionRe.MatchString(region) {
			regionFlag = " --region " + shellQuote(region)
		}
		f := Finding{
			ResourceType: "FOCUS/" + service,
			ResourceID:   resourceID,
			Action:       "review-focus-waste",
			Reason:       reason,
			Evidence:     fmt.Sprintf("FOCUS service=%s resource=%s region=%s effective_cost=$%.2f consumed=%.2f %s", service, resourceID, region, cost, consumed, unit),
			NextSteps: []string{
				fmt.Sprintf("aws resourcegroupstaggingapi get-resources --resource-arn-list %s%s", shellQuote(resourceID), regionFlag),
				fmt.Sprintf("aws ce get-cost-and-usage --time-period %s --granularity MONTHLY --metrics BlendedCost%s", ceTimePeriod, regionFlag),
			},
			EstimatedMonthlySavingsUSD: cost,
			Tags:                       tags,
		}
		report.Findings = append(report.Findings, f)
		report.TotalFindings++
		report.EstimatedMonthlySavingsUSD += cost
	}
	report.EstimatedMonthlySavingsUSD = math.Round(report.EstimatedMonthlySavingsUSD*100) / 100
	return report, nil
}
