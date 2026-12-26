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
{{- define "secret-manager.setupPaths" -}}
- {path: /, type: Exact}
- {path: /app.js, type: Exact}
- {path: /app.css, type: Exact}
- {path: /auth, type: Prefix}
- {path: /v1/system, type: Exact}
- {path: /v1/system/initialize, type: Exact}
- {path: /v1/system/confirm, type: Exact}
{{- if .Values.kms.enabled }}
- {path: /v1/system/enable-auto-unseal, type: Exact}
{{- end }}
{{- if and .Values.engines.issuerSecret .Values.engines.revocationOrigin }}
- {path: /v1/pki/crl, type: Exact}
- {path: /v1/pki/ocsp, type: Prefix}
{{- end }}
{{- if eq (int .Values.replicaCount) 1 }}
- {path: /v1/system/unseal, type: Exact}
{{- end }}
{{- end -}}
