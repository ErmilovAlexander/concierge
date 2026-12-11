{{- define "secret-manager.fullname" -}}
{{- printf "%s-sm" .Release.Name | trunc 52 | trimSuffix "-" -}}
{{- end -}}
{{- define "secret-manager.selector" -}}
{{ include "secret-manager.labels" . }}
app.kubernetes.io/component: manager
{{- end -}}
{{- define "secret-manager.labels" -}}
app.kubernetes.io/name: secret-manager
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "secret-manager.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
{{- end -}}
{{- define "secret-manager.cnpg" -}}
{{ include "secret-manager.fullname" . }}-db
{{- end -}}
