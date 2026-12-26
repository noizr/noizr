# Builds one image per component. Pick one with --target:
#   docker build -f deployments/docker/Dockerfile --target receiver -t noizr-receiver .

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY pkg ./pkg

ARG TARGETOS TARGETARCH
ARG VERSION=dev COMMIT=unknown DATE=unknown
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags="-s -w -X noizr/pkg/version.Version=$VERSION -X noizr/pkg/version.Commit=$COMMIT -X noizr/pkg/version.Date=$DATE" \
    -o /out/ ./cmd/...

# Runs as a non-root user and holds only CA certificates and time zones.
# There is no shell, so health checks are left to Kubernetes.
FROM gcr.io/distroless/static-debian12:nonroot AS runtime
LABEL org.opencontainers.image.source="https://github.com/noizr/noizr"
WORKDIR /app
EXPOSE 8080

FROM runtime AS receiver
COPY --from=builder /out/receiver /app/receiver
CMD ["./receiver"]

FROM runtime AS processor
COPY --from=builder /out/processor /app/processor
CMD ["./processor"]

FROM runtime AS forwarder
COPY --from=builder /out/forwarder /app/forwarder
CMD ["./forwarder"]

FROM runtime AS console
COPY --from=builder /out/console /app/console
CMD ["./console"]

FROM runtime AS agent
COPY --from=builder /out/agent /app/agent
CMD ["./agent"]
