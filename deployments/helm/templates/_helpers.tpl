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

{{/* -------------------------------------------------------------------
     Fallback for redis.secretName
     Needed when our parent templates call it and the Bitnami helper is
     not in scope (disabled chart, signature change, etc.).
*/}}
{{- define "redis.secretName" -}}
{{- print .Release.Name "-redis" -}}
{{- end -}}

{{/* fallback – name of the secret that stores the OpenAI API-key */}}
{{- define "openai.secretName" -}}
{{- printf "%s-openai" .Release.Name -}}
{{- end -}}

{{/* fallback – name of the secret that stores the Forwarder auth-token */}}
{{- define "forwarder.secretName" -}}
{{- printf "%s-forwarder" .Release.Name -}}
{{- end -}} 