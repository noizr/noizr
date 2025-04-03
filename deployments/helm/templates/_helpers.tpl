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