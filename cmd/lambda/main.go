package main

import (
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
