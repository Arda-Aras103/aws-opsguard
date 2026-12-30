# AWS OpsGuard — standard Go + Terraform commands (just --list)

default:
    @just --list

# Build all Go packages
build:
    go build ./...

# Run unit tests
test:
    go test -v ./...

# Format and vet Go code
check:
    gofmt -w .
    go vet ./...

# Validate Terraform modules
tf-validate:
    @for dir in modules/*; do [ -d "$$dir" ] && (cd "$$dir" && terraform fmt -check -recursive && terraform validate) || true; done

# Audit Terraform modules with tflint and trivy
tf-audit:
    tflint --recursive --config="$(pwd)/.tflint.hcl"
    trivy config .

# Scan Go dependencies, repo secrets, and GitHub Actions workflows
sec-scan:
    trivy fs --scanners vuln,secret .
    zizmor .github/workflows

# Clean build artifacts
clean:
    go clean ./...
