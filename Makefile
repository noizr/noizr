# Noizr - Universal SOC AI Plugin
# Makefile for building, testing, and running development environment

# Variables
BINARY_DIR := bin
RECEIVER := $(BINARY_DIR)/receiver
PROCESSOR := $(BINARY_DIR)/processor
FORWARDER := $(BINARY_DIR)/forwarder
CONSOLE := $(BINARY_DIR)/console
AGENT := $(BINARY_DIR)/agent
GO_FILES := $(shell find . -type f -name '*.go' -not -path "./vendor/*")
WEB_FILES := $(wildcard cmd/console/web/*)
DOCKER_TAG := latest
DOCKER_REPO := ghcr.io/noizr
COMPONENTS := receiver processor forwarder console agent
# Target platforms for the container image
DOCKER_PLATFORMS := linux/amd64,linux/arm64
DOCKER_BUILD_ARGS = -f deployments/docker/Dockerfile \
	--build-arg VERSION=$(shell git describe --tags --always --dirty) \
	--build-arg COMMIT=$(shell git rev-parse HEAD) \
	--build-arg DATE=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)

# Default goal
.PHONY: all
all: build

# Create binary directory
$(BINARY_DIR):
	mkdir -p $(BINARY_DIR)

# Build all components
.PHONY: build
build: $(BINARY_DIR) $(RECEIVER) $(PROCESSOR) $(FORWARDER) $(CONSOLE) $(AGENT)

# Build receiver
$(RECEIVER): $(GO_FILES)
	go build -o $(RECEIVER) ./cmd/receiver

# Build processor
$(PROCESSOR): $(GO_FILES)
	go build -o $(PROCESSOR) ./cmd/processor

# Build forwarder
$(FORWARDER): $(GO_FILES)
	go build -o $(FORWARDER) ./cmd/forwarder

# Build console
$(CONSOLE): $(GO_FILES) $(WEB_FILES)
	go build -o $(CONSOLE) ./cmd/console

# Build agent
$(AGENT): $(GO_FILES)
	go build -o $(AGENT) ./cmd/agent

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

# Build the Docker images for this machine
.PHONY: docker-build
docker-build:
	for component in $(COMPONENTS); do \
		docker build $(DOCKER_BUILD_ARGS) --target $$component \
			-t $(DOCKER_REPO)/noizr-$$component:$(DOCKER_TAG) . || exit 1; \
	done

# Build the Docker images for all platforms and push them
.PHONY: docker-push
docker-push: docker-init
	for component in $(COMPONENTS); do \
		docker buildx build $(DOCKER_BUILD_ARGS) --target $$component \
			--platform $(DOCKER_PLATFORMS) \
			-t $(DOCKER_REPO)/noizr-$$component:$(DOCKER_TAG) --push . || exit 1; \
	done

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
	go run ./cmd/receiver --config ./config-example.yaml --log-level debug

# Run processor in development mode
.PHONY: run-processor
run-processor:
	go run ./cmd/processor --port 8081 --config ./config-example.yaml --log-level debug

# Run forwarder in development mode
.PHONY: run-forwarder
run-forwarder:
	go run ./cmd/forwarder --port 8082 --config ./config-example.yaml --log-level debug

# Run console in development mode, on http://localhost:8083
.PHONY: run-console
run-console:
	go run ./cmd/console --port 8083 --config ./config-example.yaml --log-level debug

# Install dependencies
.PHONY: deps
deps:
	go mod download
	go mod tidy

# Install Helm chart. Put your settings, such as the OpenAI key, in values-custom.yaml
.PHONY: helm-install-dev
helm-install-dev:
	helm dependency update ./deployments/helm
	helm upgrade --install noizr ./deployments/helm -f values-custom.yaml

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
	@echo "  make docker-build   Build the Docker images for this machine"
	@echo "  make docker-push    Build and push the images ($(DOCKER_PLATFORMS))"
	@echo "  make dev-env        Start development environment (Redis)"
	@echo "  make dev-env-stop   Stop development environment"
	@echo "  make run-receiver   Run receiver in development mode"
	@echo "  make run-processor  Run processor in development mode"
	@echo "  make run-forwarder  Run forwarder in development mode"
	@echo "  make run-console    Run console in development mode"
	@echo "  make deps           Install dependencies"
	@echo "  make helm-install-dev Install Helm chart with values-custom.yaml"
	@echo "  make help           Show this help message"

# Clean build artifacts and rebuild from scratch
.PHONY: clean-build
clean-build:
	@echo "Cleaning and rebuilding..."
	@rm -rf bin/*
	@go mod tidy
	@go build -o bin/receiver ./cmd/receiver
	@go build -o bin/processor ./cmd/processor
	@go build -o bin/forwarder ./cmd/forwarder
	@go build -o bin/console ./cmd/console
	@go build -o bin/agent ./cmd/agent
	@echo "Build complete."
