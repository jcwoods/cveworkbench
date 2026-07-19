{{- define "cveworkbench.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- .Release.Name }}-secrets
{{- end -}}
{{- end -}}

{{- /*
Build a fully-qualified image reference. Call with a dict:
  (dict "registry" .Values.imageRegistry "image" .Values.<svc>.image)
When registry is empty the repository is used as-is (cluster default registry);
otherwise it is prefixed as "<registry>/<repository>:<tag>".
*/ -}}
{{- define "cveworkbench.image" -}}
{{- $registry := .registry | default "" | trimSuffix "/" -}}
{{- $image := .image -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry $image.repository $image.tag -}}
{{- else -}}
{{- printf "%s:%s" $image.repository $image.tag -}}
{{- end -}}
{{- end -}}

{{- define "cveworkbench.labels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
