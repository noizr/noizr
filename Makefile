# Noizr - Universal SOC AI Plugin
# Makefile for building, testing, and running development environment

# Variables
BINARY_DIR := bin
RECEIVER := $(BINARY_DIR)/receiver
PROCESSOR := $(BINARY_DIR)/processor
FORWARDER := $(BINARY_DIR)/forwarder
GO_FILES := $(shell find . -type f -name '*.go' -not -path "./vendor/*")
DOCKER_TAG := latest
DOCKER_REPO := ghcr.io/noizr/noizr
# Target platforms for the container image
DOCKER_PLATFORMS := linux/amd64,linux/arm64

# Default goal
.PHONY: all
all: build

# Create binary directory
$(BINARY_DIR):
	mkdir -p $(BINARY_DIR)

# Build all components
.PHONY: build
build: $(BINARY_DIR) $(RECEIVER) $(PROCESSOR) $(FORWARDER)

# Build receiver
$(RECEIVER):
	go build -o $(RECEIVER) ./cmd/receiver

# Build processor
$(PROCESSOR):
	go build -o $(PROCESSOR) ./cmd/processor

# Build forwarder
$(FORWARDER):
	go build -o $(FORWARDER) ./cmd/forwarder

# Run all tests
.PHONY: test
test:
	go test -v ./...

# Run tests with coverage
.PHONY: test-coverage
test-coverage:
	go test -cover ./...
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

# Run integration tests
.PHONY: test-integration
test-integration:
	go test -tags=integration ./...

# Run benchmarks
.PHONY: benchmark
benchmark:
	go test -bench=. ./...

# Run linting
.PHONY: lint
lint:
	go vet ./...
	test -z $(shell gofmt -l $(GO_FILES))

# Format code
.PHONY: fmt
fmt:
	gofmt -w $(GO_FILES)

# Clean build artifacts
.PHONY: clean
clean:
	rm -rf $(BINARY_DIR)
	rm -f coverage.out coverage.html

# Ensure a buildx builder exists (idempotent)
.PHONY: docker-init
docker-init:
	@docker buildx ls | grep -q noizr-builder || \
	    docker buildx create --name noizr-builder --use

# Build Docker image
.PHONY: docker-build
docker-build: docker-init
	docker buildx build \
		--platform $(DOCKER_PLATFORMS) \
		--build-arg VERSION=$(shell git describe --tags --always --dirty) \
		--build-arg COMMIT=$(shell git rev-parse HEAD) \
		--build-arg DATE=$(shell date -u +%Y-%m-%dT%H:%M:%SZ) \
		-t $(DOCKER_REPO):$(DOCKER_TAG) \
		-f deployments/docker/Dockerfile \
		--push .

# Push Docker image
.PHONY: docker-push
docker-push: docker-build
	@echo "Image $(DOCKER_REPO):$(DOCKER_TAG) pushed with platforms ($(DOCKER_PLATFORMS))"

# Development environment with Redis
.PHONY: dev-env
dev-env:
	docker run -d --name noizr-redis -p 6379:6379 redis:alpine
	@echo "Redis started on localhost:6379"

# Stop development environment
.PHONY: dev-env-stop
dev-env-stop:
	docker stop noizr-redis || true
	docker rm noizr-redis || true

# Run receiver in development mode
.PHONY: run-receiver
run-receiver:
	go run cmd/receiver/main.go --config ./config-example.yaml --log-level debug

# Run processor in development mode
.PHONY: run-processor
run-processor:
	go run cmd/processor/main.go --config ./config-example.yaml --log-level debug

# Run forwarder in development mode
.PHONY: run-forwarder
run-forwarder:
	go run cmd/forwarder/main.go --config ./config-example.yaml --log-level debug

# Install dependencies
.PHONY: deps
deps:
	go mod download
	go mod tidy

# Generate Helm values file
.PHONY: helm-values
helm-values:
	cp deployments/helm/values-example.yaml deployments/helm/my-values.yaml
	@echo "Custom values file created at deployments/helm/my-values.yaml"

# Install Helm chart in development mode
.PHONY: helm-install-dev
helm-install-dev:
	helm install noizr ./deployments/helm -f deployments/helm/values-example.yaml

# Help documentation
.PHONY: help
help:
	@echo "Noizr - Universal SOC AI Plugin"
	@echo ""
	@echo "Usage:"
	@echo "  make build          Build all binaries"
	@echo "  make test           Run tests"
	@echo "  make test-coverage  Run tests with coverage report"
	@echo "  make test-integration Run integration tests"
	@echo "  make benchmark      Run benchmarks"
	@echo "  make lint           Run linting checks"
	@echo "  make fmt            Format code"
	@echo "  make clean          Clean build artifacts"
	@echo "  make docker-build   Build & push multi-arch image ($(DOCKER_PLATFORMS))"
	@echo "  make docker-push    Same as docker-build (kept for compatibility)"
	@echo "  make dev-env        Start development environment (Redis)"
	@echo "  make dev-env-stop   Stop development environment"
	@echo "  make run-receiver   Run receiver in development mode"
	@echo "  make run-processor  Run processor in development mode"
	@echo "  make run-forwarder  Run forwarder in development mode"
	@echo "  make deps           Install dependencies"
	@echo "  make helm-values    Generate custom Helm values file"
	@echo "  make helm-install-dev Install Helm chart with example values"
	@echo "  make help           Show this help message"

# Clean build artifacts and rebuild from scratch
.PHONY: clean-build
clean-build:
	@echo "Cleaning and rebuilding..."
	@rm -rf bin/*
	@go mod tidy
	@go build -o bin/receiver ./cmd/receiver
	@go build -o bin/processor ./cmd/processor
	@echo "Build complete." 