{{- define "noizr-agent.name" -}}
{{- printf "%s-agent" (.Release.Name | trimSuffix "-agent") | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "noizr-agent.selectorLabels" -}}
app.kubernetes.io/name: noizr-agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "noizr-agent.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "noizr-agent.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "noizr-agent.serverURL" -}}
{{- tpl (required "Set server.url to the address of the noizr receiver" .Values.server.url) . | trimSuffix "/" -}}
{{- end -}}

{{- define "noizr-agent.cluster" -}}
{{- required "Set cluster to the name the cluster has in the console" .Values.cluster -}}
{{- end -}}

{{- define "noizr-agent.tokenSecretName" -}}
{{- if .Values.existingSecret -}}
{{- tpl .Values.existingSecret . -}}
{{- else -}}
{{- include "noizr-agent.name" . -}}
{{- end -}}
{{- end -}}
