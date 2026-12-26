{{/*
Expand the name of the chart.
*/}}
{{- define "noizr.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "noizr.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "noizr.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "noizr.labels" -}}
helm.sh/chart: {{ include "noizr.chart" . }}
{{ include "noizr.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "noizr.selectorLabels" -}}
app.kubernetes.io/name: {{ include "noizr.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Redis address: config.redis.address, or the bundled Redis
*/}}
{{- define "noizr.redisAddress" -}}
{{- if .Values.config.redis.address -}}
{{- .Values.config.redis.address -}}
{{- else if .Values.redis.enabled -}}
{{- printf "%s-master:6379" (include "common.names.fullname" .Subcharts.redis) -}}
{{- else -}}
{{- fail "config.redis.address is required when redis.enabled is false" -}}
{{- end -}}
{{- end -}}

{{/* Names of the secrets this chart creates */}}
{{- define "noizr.openaiSecretName" -}}
{{- .Values.config.openai.existingSecret | default (printf "%s-openai" .Release.Name) -}}
{{- end -}}

{{- define "noizr.forwarderSecretName" -}}
{{- printf "%s-forwarder" .Release.Name -}}
{{- end -}}

{{- define "noizr.credentialsSecretName" -}}
{{- .Values.credentials.existingSecret | default (printf "%s-credentials" .Release.Name) -}}
{{- end -}}

{{- define "noizr.externalRedisSecretName" -}}
{{- printf "%s-external-redis" .Release.Name -}}
{{- end -}}

{{/*
Redis password variable, from the secret of the bundled Redis or from
config.redis.password for an external one
*/}}
{{- define "noizr.redisPasswordEnv" -}}
{{- if .Values.config.redis.password -}}
- name: NOIZR_REDIS_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "noizr.externalRedisSecretName" . }}
      key: redis-password
{{- else if and .Values.redis.enabled .Values.redis.auth.enabled -}}
- name: NOIZR_REDIS_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "redis.secretName" .Subcharts.redis }}
      key: {{ include "redis.secretPasswordKey" .Subcharts.redis }}
{{- end -}}
{{- end -}}

{{/* Liveness only checks the process, so that a Redis outage restarts nothing */}}
{{- define "noizr.probes" -}}
livenessProbe:
  tcpSocket:
    port: http
  initialDelaySeconds: 10
  periodSeconds: 10
  timeoutSeconds: 5
  failureThreshold: 3
readinessProbe:
  {{- if .Values.health.enabled }}
  httpGet:
    path: {{ .Values.health.path }}
    port: http
  {{- else }}
  tcpSocket:
    port: http
  {{- end }}
  initialDelaySeconds: 2
  periodSeconds: 5
  timeoutSeconds: 3
  failureThreshold: 3
{{- end -}}
