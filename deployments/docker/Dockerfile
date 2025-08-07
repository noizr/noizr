# Build stage - use pre-built binaries from GitHub Actions
FROM alpine:3.18 AS builder

# Install necessary tools
RUN apk add --no-cache ca-certificates

WORKDIR /app

# Copy pre-built binaries (these will be provided by the workflow)
COPY noizr-receiver-linux-* /app/receiver
COPY noizr-processor-linux-* /app/processor  
COPY noizr-forwarder-linux-* /app/forwarder

# Make binaries executable
RUN chmod +x /app/receiver /app/processor /app/forwarder

# Runtime base stage
FROM alpine:3.18 AS runtime-base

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

# Switch to non-root user
USER noizr

# Receiver target
FROM runtime-base AS receiver

# Copy the receiver binary
COPY --from=builder --chown=noizr:noizr /app/receiver /app/

# Expose port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Default command
CMD ["./receiver"]

# Processor target
FROM runtime-base AS processor

# Copy the processor binary
COPY --from=builder --chown=noizr:noizr /app/processor /app/

# Expose port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Default command
CMD ["./processor"]

# Forwarder target
FROM runtime-base AS forwarder

# Copy the forwarder binary
COPY --from=builder --chown=noizr:noizr /app/forwarder /app/

# Expose port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Default command
CMD ["./forwarder"] 