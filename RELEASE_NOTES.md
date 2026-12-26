# Noizr v1.4.0 - The console shows how findings are connected

## New pages

- **Overview.** It opens first and shows what is left of all events and CVEs: the risks that need you, the state of each cluster and the alerts of the last two weeks.
- **Risks.** Alerts and critical CVEs that belong together are one entry, the most urgent first. A picture connects the cluster, workload, programs, CVEs and alerts.
- **Map.** Everything behind the current risks in one picture. Select a box to see only what it is connected to.

## The other pages

- **A new look** for the whole console, dark by default, with a light theme.
- **You choose the cluster once**, at the top, instead of on each page.

## Before you upgrade

- **The console opens the Overview** instead of the alerts. Links to alerts still work.
- **Critical CVEs in running programs** are only found as risks if `processes.enabled` is set for the agent. Without it, they show up only for programs that alerted.
- There is nothing to configure or migrate.

---

# Noizr v1.3.0 - Alerts, CVEs and processes in one view

## Containers and machines

- **New Runtime page.** It lists every container and machine with its open alerts, processes and CVEs, the most urgent first. Search for a CVE to see where it runs.
- **CVEs come from Trivy Operator**, which you install in each cluster. Noizr has no scanner of its own.
- **Running processes**, in containers and directly on the machines, if you set `processes.enabled` for the agent.

## Alerts

- **Each alert shows its processes**, what started them, and the CVEs of the image. Those in the programs that alerted come first.
- **The AI knows the CVEs** and considers whether the events fit the exploitation of one.

## Export

- **OCSF.** With `forwarder.format: ocsf`, the forwarder sends Detection Findings of the Open Cybersecurity Schema Framework 1.8.0.

## Before you upgrade

- **The agent reports more.** It sends the names, images and nodes of all running containers to noizr, and may read `vulnerabilityreports`.
- **`processes.enabled` is off by default.** It runs one more pod on every node, as root, in the machine's process namespace and with the capability `SYS_PTRACE`.
- **CVEs of the image are part of the AI request**, so a request can be longer.
- **Webhook messages have more fields**: `target` and `vulnerabilities`. The existing ones did not change.
- Noizr was tested with Trivy Operator 0.37.0. Its resources are `v1alpha1`, so a new version can require an update of noizr.

---

# Noizr v1.2.0 - Web console and central Falco management

## Alerts

- **Machines and clusters are kept apart.** Before, alerts from different machines were merged if they did not come from a container.
- **Repeats are counted.** The same event is analyzed once. If it comes back within an hour, it is added to the earlier alert without another AI call or notification.
- **Credentials are masked** before an event is stored or sent to the AI, as far as noizr recognizes them.
- **Only known senders are accepted.** Falco needs a token.
- **All results are kept** for 30 days, including those the AI judged harmless, with its reasoning.

## Web console

- Review alerts, see why the AI decided as it did, and mark false positives.
- See which rules alert most, and the state of Falco on every node of every cluster.

## Rule tuning

- Noizr suggests a Falco rule exception from a false positive and shows what it would have hidden. After your approval it is rolled out through the Falco operator.
- Exceptions that Falco cannot load are taken back.

## Several clusters

- A new agent runs next to Falco in each cluster. It has its own chart, `noizr-agent`, which can also install Falco.

## Before you upgrade

- **Falco has to send a token**, or its alerts are refused. After the upgrade, change `http_output.url` to `http://local:<token>@<release>-receiver.<namespace>:8080/api/events/falco`. The token is in the secret `<release>-credentials` as `cluster-token`. To keep the old URL working until then, set `receiver.allowAnonymous: true`.
- **Tools that only render the chart**, such as Argo CD, need `credentials.existingSecret`. Otherwise the token and the admin password change with every render.
- **The agent gets permissions**: it may read pods in the cluster and the resources of the Falco operator, and create `Rulesfile` resources, of which it changes only `noizr-tuning`. Set `agent.enabled: false` if you don't want it.
- **Webhook messages have more fields.** The existing ones did not change. Set `processor.repeatWindowMinutes: 0` to be notified about repeats as before.
- The Falco operator's resources are still `v1alpha1`. Noizr was tested with operator 0.5.0 and Falco 0.45.2.

---

# Noizr v1.1.1 - v1.1.0, working

v1.1.0 could not be deployed from its Helm chart, and several features in its notes were not connected to the code. This release makes them work.

## Alerts

- **Real AI verdicts**: whether it is a threat, its severity, confidence and recommendation come from the model. Before, confidence was always 0.85, so nothing was filtered.
- **No lost alerts**: events stay in Redis until they are handled. Before, an OpenAI error or a restart lost them.
- **Unanalyzable events are passed on** with a severity from the Falco priority, instead of being dropped.
- **The forwarder retries** as `retry_count` says and removes an event only after the webhook accepted it. A webhook can receive an event twice.
- **New default model** `gpt-6-luna`. OpenAI shut down `gpt-4`, the previous default, on October 23, 2026.
- **The circuit breaker is connected** to the AI calls and closes again after an outage.
- **New settings**: `openai.base_url`, `openai.reasoning_effort` and `openai.timeout`.

## Deployment

- **Images** are named `ghcr.io/noizr/noizr-receiver`, `-processor` and `-forwarder`, as the chart expects. They are built from source for amd64 and arm64.
- **Health and metrics** are served by all three components. Before, Kubernetes kept restarting the processor and forwarder.
- **The forwarder is deployed only when enabled**. Before, it exited at once and restarted forever.
- **Any release name, an external Redis and an existing OpenAI secret** work with the chart.
- **The webhook token** is no longer written to the ConfigMap.
- **Redis** uses chart 22.0.7 with the `bitnamilegacy` images, which no longer get updates.

## Before you upgrade

- If your config sets `model: gpt-4`, change it. For a model without reasoning, set `reasoning_effort` to `""`.
- In the chart, forwarder and processor settings belong under `forwarder` and `processor`. The copies under `config` never had an effect and are gone, as are the unused `ingress` and `serviceAccount` values.
- `imagePullSecrets` is read from `global.imagePullSecrets`.
- `monitoring.enabled` now creates a PodMonitor for all components instead of a ServiceMonitor for the receiver.
- The container images have no shell. The processor always runs as a single replica.

---

# Noizr v1.1.0 - Enhanced Production Features

## 🎉 Overview

This release enhances Noizr with production-ready features including comprehensive observability, reliability improvements, and enterprise-grade deployment capabilities while maintaining full backward compatibility.

## 🚀 New Features

### 📊 **Observability & Monitoring**
- **Prometheus Metrics**: Comprehensive metrics collection for events, processing, errors, and AI usage
- **Health Checks**: Robust health monitoring for Redis and AI providers with detailed status reporting
- **ServiceMonitor**: Automatic Prometheus discovery and scraping configuration
- **Cost Tracking**: AI token usage and cost estimation metrics
- **Queue Monitoring**: Real-time queue size and processing rate tracking

### 🔒 **Reliability & Resilience**
- **Circuit Breaker Pattern**: Prevents cascading failures with configurable failure thresholds
- **Graceful Degradation**: System continues operating when external services are unavailable
- **Health Endpoints**: `/health` endpoint with detailed component status
- **Error Tracking**: Comprehensive error metrics by component and type

### ⚡ **Scalability & Performance**
- **Horizontal Pod Autoscaler**: Automatic scaling based on CPU and memory usage
- **Pod Disruption Budget**: Ensures high availability during cluster maintenance
- **Rolling Updates**: Zero-downtime deployments with configurable strategies
- **Resource Management**: Proper CPU and memory limits with requests

### 🛡️ **Security Enhancements**
- **Non-Root Containers**: All containers run as non-root user (UID 1000)
- **Security Contexts**: Kubernetes security contexts for pod security
- **Network Policies**: Secure network communication between components
- **Secret Management**: Environment variable overrides for sensitive data

## 📦 **Infrastructure Improvements**

### 🐳 **Docker Enhancements**
- **Multi-Stage Builds**: Smaller, more secure container images
- **Health Checks**: Built-in container health monitoring
- **Version Injection**: Git commit and build information in binaries
- **Security Hardening**: Non-root user, minimal runtime dependencies

### ☸️ **Kubernetes Features**
- **Enhanced Helm Charts**: Production-ready deployment templates
- **Service Accounts**: Proper RBAC and service account management
- **Node Affinity**: Configurable pod placement strategies
- **Tolerations**: Support for tainted nodes and special hardware

## ⚙️ **Configuration & Management**

### 🔧 **Enhanced Configuration**
- **Validation**: Comprehensive validation for all configuration parameters
- **Environment Variables**: Secure secret management via environment variables
- **Defaults**: Sensible defaults with extensive customization options
- **Error Handling**: Detailed error messages for configuration issues

### 📋 **New Configuration Sections**
```yaml
# Metrics configuration
metrics:
  enabled: true
  path: "/metrics"

# Health check configuration
health:
  enabled: true
  path: "/health"

# Circuit breaker configuration
circuit_breaker:
  failure_threshold: 5
  timeout: "30s"
  success_threshold: 3

# Logging configuration
logging:
  level: "info"
  format: "json"
  output_path: ""
```

## 📈 **Available Metrics**

### Event Metrics
- `noizr_events_received_total` - Events received by source and rule
- `noizr_events_processed_total` - Events processed by severity and confidence
- `noizr_events_forwarded_total` - Events forwarded to external systems

### Processing Metrics
- `noizr_processing_duration_seconds` - Processing time by component
- `noizr_ai_analysis_duration_seconds` - AI analysis time
- `noizr_queue_size` - Current queue sizes

### Error & Health Metrics
- `noizr_errors_total` - Errors by component and type
- `noizr_health_status` - Component health status (1=healthy, 0=unhealthy)

### AI Metrics
- `noizr_ai_tokens_used_total` - Token usage by model and type
- `noizr_ai_cost_estimate_usd` - Estimated AI costs

## 🧪 **Testing & Quality**

### ✅ **Testing Framework**
- **Unit Tests**: Comprehensive test coverage for metrics and utilities
- **Integration Tests**: Framework for end-to-end testing
- **Benchmarks**: Performance benchmarking capabilities
- **Coverage Reporting**: Detailed test coverage analysis

### 🔧 **Code Quality**
- **Linting**: Enhanced code quality checks
- **Formatting**: Consistent code formatting
- **Validation**: Configuration and input validation

## 🔄 **Backward Compatibility**

This release maintains full backward compatibility with v1.0.0:
- All existing configuration options continue to work
- API endpoints remain unchanged
- Existing deployments can be upgraded without configuration changes
- New features are opt-in and disabled by default

## 🚀 **Deployment Features**

### Autoscaling Configuration
```yaml
autoscaling:
  enabled: false  # Disabled by default
  minReplicas: 1
  maxReplicas: 10
  cpu:
    targetAverageUtilization: 70
  memory:
    targetAverageUtilization: 80
```

### Monitoring Configuration
```yaml
monitoring:
  enabled: false  # Disabled by default
  scrapeInterval: "30s"
  scrapeTimeout: "10s"
```

## 🔧 **Upgrade Guide**

### From v1.0.0 to v1.1.0

1. **No Breaking Changes**: Existing configurations work without modification
2. **Optional Features**: Enable new features as needed:
   ```yaml
   # Enable metrics (optional)
   metrics:
     enabled: true
   
   # Enable health checks (optional)
   health:
     enabled: true
   ```
3. **Gradual Rollout**: Deploy with new features disabled first, then enable incrementally

## 📊 **Performance Improvements**

- **Reduced Memory Usage**: Optimized data structures and processing
- **Faster Startup**: Improved initialization and health checking
- **Better Error Handling**: Graceful degradation and recovery
- **Enhanced Logging**: Structured logging with configurable levels

## 🔮 **Future Roadmap**

### Planned Features for v1.2.0
- **Additional AI Providers**: Support for Azure OpenAI, Anthropic Claude
- **Advanced Correlation**: Cross-source event correlation
- **Web Dashboard**: Real-time monitoring and management UI
- **Alert Rules**: Configurable alerting based on metrics
- **Data Retention**: Configurable event retention policies

## 🎯 **Contributors**

This release includes contributions from the Noizr development team with focus on:
- Production readiness and reliability
- Enterprise security requirements
- Kubernetes best practices
- Observability and monitoring
- Performance optimization

## 🔗 **Documentation**

- [Installation Guide](README.md#setup-and-deployment)
- [Configuration Reference](README.md#configuration)
- [Monitoring Setup](README.md#monitoring-and-operations)
- [Troubleshooting Guide](README.md#troubleshooting)

---

**Noizr v1.1.0** enhances the existing functionality with production-ready features while maintaining full backward compatibility. This release makes Noizr suitable for enterprise environments without requiring any changes to existing deployments.
