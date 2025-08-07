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
COPY --from=builder --chown=noizr:noizr /app/receiver /app/
COPY --from=builder --chown=noizr:noizr /app/processor /app/
COPY --from=builder --chown=noizr:noizr /app/forwarder /app/

# Switch to non-root user
USER noizr

# Expose port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Default command (can be overridden)
CMD ["./receiver"] 