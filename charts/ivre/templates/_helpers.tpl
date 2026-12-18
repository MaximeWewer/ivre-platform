{{- define "ivre.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ivre.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Labels of a component: include "ivre.labels" (dict "root" . "component" "web") */}}
{{- define "ivre.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "ivre.selectorLabels" . }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
app.kubernetes.io/part-of: ivre-platform
{{- with .root.Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "ivre.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ivre.name" .root | quote }}
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* A digest wins over the tag. An image of this repository defaults to appVersion. */}}
{{- define "ivre.image" -}}
{{- if .image.digest -}}
{{- printf "%s@%s" .image.repository .image.digest -}}
{{- else -}}
{{- printf "%s:%s" .image.repository (toString (default .root.Chart.AppVersion .image.tag)) -}}
{{- end -}}
{{- end -}}

{{/* Settings shared by every pod. */}}
{{- define "ivre.podCommon" -}}
automountServiceAccountToken: false
enableServiceLinks: false
serviceAccountName: {{ default (include "ivre.fullname" .) .Values.serviceAccount.name }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
securityContext:
  {{- toYaml .Values.podSecurityContext | nindent 2 }}
{{- with .Values.priorityClassName }}
priorityClassName: {{ . }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* Secret and key that hold the URL of MongoDB. */}}
{{- define "ivre.mongodbSecret" -}}
{{- if .Values.mongodb.community.enabled -}}
{{- printf "%s-mongodb-ivre-ivre" (include "ivre.fullname" .) -}}
{{- else -}}
{{- required "mongodb.existingSecret is required when mongodb.community.enabled is false" .Values.mongodb.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "ivre.mongodbSecretKey" -}}
{{- if .Values.mongodb.community.enabled -}}connectionString.standardSrv{{- else -}}{{ .Values.mongodb.secretKey }}{{- end -}}
{{- end -}}

{{/* Environment shared by every container of IVRE. */}}
{{- define "ivre.env" -}}
- name: IVRE_DB
  valueFrom:
    secretKeyRef: {name: {{ include "ivre.mongodbSecret" . }}, key: {{ include "ivre.mongodbSecretKey" . }}}
{{- if .Values.extraConfig }}
- {name: IVRE_CONF, value: /config/ivre.conf}
{{- end }}
{{- end -}}
