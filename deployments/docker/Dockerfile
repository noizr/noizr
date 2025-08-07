# Build stage
FROM golang:1.23-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /app

# Copy dependencies first for better caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the binaries with optimizations
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -a -installsuffix cgo \
    -ldflags="-s -w -X main.version=${VERSION:-dev} -X main.commit=${COMMIT:-unknown} -X main.date=${DATE:-unknown}" \
    -o /go/bin/receiver ./cmd/receiver

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -a -installsuffix cgo \
    -ldflags="-s -w -X main.version=${VERSION:-dev} -X main.commit=${COMMIT:-unknown} -X main.date=${DATE:-unknown}" \
    -o /go/bin/processor ./cmd/processor

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -a -installsuffix cgo \
    -ldflags="-s -w -X main.version=${VERSION:-dev} -X main.commit=${COMMIT:-unknown} -X main.date=${DATE:-unknown}" \
    -o /go/bin/forwarder ./cmd/forwarder

# Runtime stage
FROM alpine:3.18

# Install runtime dependencies
RUN apk --no-cache add \
    ca-certificates \
    tzdata \
    && rm -rf /var/cache/apk/*

# Create non-root user
RUN addgroup -g 1000 noizr && \
    adduser -D -s /bin/sh -u 1000 -G noizr noizr

# Create necessary directories
RUN mkdir -p /app/config /app/logs && \
    chown -R noizr:noizr /app

WORKDIR /app

# Copy the binaries from the builder stage
COPY --from=builder --chown=noizr:noizr /go/bin/receiver /app/
COPY --from=builder --chown=noizr:noizr /go/bin/processor /app/
COPY --from=builder --chown=noizr:noizr /go/bin/forwarder /app/

# Switch to non-root user
USER noizr

# Expose port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Default command (can be overridden)
CMD ["./receiver"] 