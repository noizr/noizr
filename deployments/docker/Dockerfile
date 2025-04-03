FROM golang:1.20-alpine AS builder

WORKDIR /app

# Copy dependencies first for caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the binary with CGO disabled and flags for smaller binaries
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -ldflags="-s -w" -o /go/bin/receiver ./cmd/receiver
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -ldflags="-s -w" -o /go/bin/processor ./cmd/processor
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -ldflags="-s -w" -o /go/bin/forwarder ./cmd/forwarder

# Create minimal runtime image
FROM alpine:3.16

RUN apk --no-cache add ca-certificates && \
    mkdir -p /app/config

WORKDIR /app

# Copy the binaries from the builder stage
COPY --from=builder /go/bin/receiver /app/
COPY --from=builder /go/bin/processor /app/
COPY --from=builder /go/bin/forwarder /app/

# Default command (can be overridden)
CMD ["./receiver"] 