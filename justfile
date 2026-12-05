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

# Clean build artifacts
clean:
    go clean ./...
