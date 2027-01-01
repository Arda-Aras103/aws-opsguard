package finops

type Config struct {
	ProtectedEnv string `json:"protected_env"`
	ExemptTagKey string `json:"exempt_tag_key"`
	TargetEnv    string `json:"target_env"`
}

type Finding struct {
	ResourceType               string            `json:"resource_type"`
	ResourceID                 string            `json:"resource_id"`
	Action                     string            `json:"action"`
	Reason                     string            `json:"reason"`
	Evidence                   string            `json:"evidence,omitempty"`
	NextSteps                  []string          `json:"next_steps,omitempty"`
	EstimatedMonthlySavingsUSD float64           `json:"estimated_monthly_savings_usd"`
	Tags                       map[string]string `json:"tags"`
}

type Report struct {
	Findings                   []Finding `json:"findings"`
	TotalFindings              int       `json:"total_findings"`
	ProtectedSkippedCount      int       `json:"protected_skipped_count"`
	EstimatedMonthlySavingsUSD float64   `json:"estimated_monthly_savings_usd"`
}

type ActionResult struct {
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Action       string `json:"action"`
	Status       string `json:"status"`
	Message      string `json:"message"`
}
