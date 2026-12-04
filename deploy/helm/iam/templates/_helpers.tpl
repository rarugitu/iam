{{/*
Base name for every object: the release name, or <release>-iam. 45
characters leave room for the CronJob name <base>-backup (52 at most).
*/}}
{{- define "iam.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 45 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 45 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "iam.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "iam.labels" -}}
{{ include "iam.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{/* Image by digest only (iam-release §1). */}}
{{- define "iam.image" -}}
{{- $d := required "image.digest is required (sha256:<64 hex>)" .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $d) -}}
{{- fail "image.digest must be sha256:<64 lowercase hex>; tags are not accepted" -}}
{{- end -}}
{{- printf "%s@%s" .Values.image.repository $d -}}
{{- end -}}

{{- define "iam.issuerHost" -}}
{{- required "issuerHost is required (e.g. iam.example.com)" .Values.issuerHost -}}
{{- end -}}

{{- define "iam.masterKeySecret" -}}
{{- required "masterKeySecret is required (an existing Secret with key master-key)" .Values.masterKeySecret -}}
{{- end -}}

{{/*
Pod security context shared by the server and the backup job: the
distroless nonroot user, with fsGroup so it can write the volumes and read
the mounted Secrets.
*/}}
{{- define "iam.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
# Re-own the volumes only when their root doesn't match, not every file at
# each start or nightly backup.
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "iam.containerSecurityContext" -}}
readOnlyRootFilesystem: true
allowPrivilegeEscalation: false
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/* The master-key Secret as a file (PRD §6), group-readable via fsGroup. */}}
{{- define "iam.masterKeyVolume" -}}
- name: master-key
  secret:
    secretName: {{ include "iam.masterKeySecret" . }}
    defaultMode: 0440
    items:
      - key: master-key
        path: master-key
{{- end -}}
