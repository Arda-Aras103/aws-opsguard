# AWS OpsGuard

[![CI](https://github.com/Arda-Aras103/aws-opsguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Arda-Aras103/aws-opsguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

![AWS OpsGuard 3D Isometric Overview](docs/hero-iso.webp)

A lightweight **FinOps scanner and guarded remediator** written in Go (`aws-sdk-go-v2`) to detect and safely clean up forgotten AWS lab/dev resources before they cause unexpected billing surprises.

Built with **dry-run defaults**, **defense-in-depth tag guardrails**, and an interface-driven `EC2API` design for fast offline unit testing. Read the full walkthrough on [AWS Builder Center](https://builder.aws.com/content/3MvD758HRRwjCDaPA6iokBvrspd/how-i-built-aws-opsguard-in-go-to-catch-forgotten-lab-resources).

## Architecture

![AWS OpsGuard Architecture](docs/architecture.png)

## What It Checks

| Resource Type | Detection Rule | Action | Monthly Savings Estimate |
| :--- | :--- | :--- | :--- |
| **Elastic IP (`eip`)** | Both `AssociationId` and `NetworkInterfaceId` are empty | `release_eip` | `$3.65 / month` |
| **EBS Volume (`ebs`)** | `State == available` and `len(Attachments) == 0` | `delete_ebs` | `sizeGiB * $0.08 / month` (gp3) |
| **EC2 Instance (`ec2`)** | `State == running` and matches `TargetEnv` (`dev`) | `stop_ec2` | `~$6.13 / month` (`t4g.micro` ref) |

## Safety Guardrails

- **Dry-run by default:** Running the CLI without `--apply` only inspects and reports findings — no AWS resources are modified.
- **Double-gate protection:** Resources tagged `env=prod` / `Environment=prod` or `opsguard:exempt=true` (case-insensitive) are skipped both during scanning and again before remediation.
- **Continue-on-error:** If a single AWS API call fails in `--apply` mode (e.g., IAM `Explicit Deny` or locked resource), OpsGuard records the failure and continues processing remaining items.

## Quick Start

> **Cost note:** Running `go test` is completely offline (`$0`), and dry-run scans only issue read-only `Describe*` EC2 API calls (`$0`).

```bash
git clone https://github.com/Arda-Aras103/aws-opsguard.git
cd aws-opsguard

# Run unit tests offline
go test -v ./...

# Safe dry-run scan (uses AWS_REGION/profile, falls back to eu-central-1)
go run ./cmd/opsguard

# Override region or emit machine-readable JSON for CI/CD
go run ./cmd/opsguard --region us-east-1 --json

# Apply remediation only after reviewing dry-run output
go run ./cmd/opsguard --apply
```

If you have [`just`](https://github.com/casey/just) installed:

```bash
just test   # go test -v ./...
just check  # gofmt + go vet
just build  # go build ./...
```

## Project Structure

```text
aws-opsguard/
├── cmd/
│   ├── opsguard/      # Local CLI entrypoint (--apply flag, dry-run default)
│   └── lambda/        # AWS Lambda handler (inspect and remediate modes, dry-run default)
├── internal/
│   └── finops/        # Scanner, guarded remediator, EC2API interface & unit tests
├── docs/
│   └── architecture.png
└── justfile
```

## Roadmap

- ~~Complete `cmd/lambda` handler (`provided.al2023`, ARM64)~~ ✅
- Terraform module (`EventBridge Scheduler` → `Step Functions` → `Lambda` + `DynamoDB` audit log + `SNS` notifications + IAM `Explicit Deny` on `env=prod`)
- Playbook B: SSM-based self-healing without opening SSH port 22

## Troubleshooting & Architectural Trade-offs

- **Forged-Tag Guardrail Bypass:** Relying solely on EventBridge/SQS event payload tags would allow an attacker or misconfigured caller to spoof `env=dev` on a production instance. The remediate Lambda performs a live `DescribeInstances` lookup before any state change and refuses mutations if live tags indicate production.
- **Dry-Run Default Over Aggressive Auto-Stop:** Defaulting `dry_run = true` adds one extra promotion step, but prevents accidental teardown during initial IAM/tag rollout across existing AWS accounts.
- **No SSH Bastion:** Remediation relies on AWS Systems Manager (SSM) + IAM instance profiles rather than port 22, trading slightly longer cold-start checks for zero public ingress surface.

## Teardown / Cleanup

```bash
cd examples/basic
terraform destroy -auto-approve
```
