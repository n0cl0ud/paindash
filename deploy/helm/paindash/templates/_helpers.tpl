{{/* Chart name, truncated to the 63 characters of a DNS label. */}}
{{- define "paindash.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Resource name: the release name, prefixed with the chart name unless it contains it. */}}
{{- define "paindash.fullname" -}}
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

{{/* Name of the Service of the metrics port, within 63 characters too. */}}
{{- define "paindash.metricsName" -}}
{{- printf "%s-metrics" (include "paindash.fullname" . | trunc 55 | trimSuffix "-") }}
{{- end }}

{{- define "paindash.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "paindash.labels" -}}
helm.sh/chart: {{ include "paindash.chart" . }}
{{ include "paindash.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "paindash.selectorLabels" -}}
app.kubernetes.io/name: {{ include "paindash.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "paindash.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "paindash.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Name of what the scanner has of its own (scanner.pod.enabled), within 63 characters too. */}}
{{- define "paindash.scannerName" -}}
{{- printf "%s-scanner" (include "paindash.fullname" . | trunc 55 | trimSuffix "-") }}
{{- end }}

{{- define "paindash.scannerLabels" -}}
helm.sh/chart: {{ include "paindash.chart" . }}
{{ include "paindash.scannerSelectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Another name than the one of paindash, whose Deployment, Services and NetworkPolicy select by name and instance. */}}
{{- define "paindash.scannerSelectorLabels" -}}
app.kubernetes.io/name: {{ printf "%s-scanner" (include "paindash.name" . | trunc 55 | trimSuffix "-") }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "paindash.scannerServiceAccountName" -}}
{{- if .Values.scanner.pod.serviceAccount.create }}
{{- default (include "paindash.scannerName" .) .Values.scanner.pod.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.scanner.pod.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Secret and key holding the token that paindash gives its scanner. */}}
{{- define "paindash.scannerSecret" -}}
{{- .Values.scanner.pod.existingSecret | default (printf "%s-token" (include "paindash.scannerName" .)) }}
{{- end }}

{{- define "paindash.scannerSecretKey" -}}
{{- if .Values.scanner.pod.existingSecret }}
{{- .Values.scanner.pod.existingSecretKey | default "token" }}
{{- else }}
{{- "token" }}
{{- end }}
{{- end }}

{{- define "paindash.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion | toString }}
{{- if .Values.image.digest }}
{{- printf "%s:%s@%s" .Values.image.repository $tag .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}
{{- end }}

{{/* Secret and key holding PAINDASH_DATABASE_URL, empty when the database comes from extraEnv/envFrom. */}}
{{- define "paindash.databaseSecret" -}}
{{- if .Values.database.existingSecret }}
{{- .Values.database.existingSecret }}
{{- else if .Values.database.url }}
{{- printf "%s-db" (include "paindash.fullname" .) }}
{{- end }}
{{- end }}

{{- define "paindash.databaseSecretKey" -}}
{{- if .Values.database.existingSecret }}
{{- .Values.database.existingSecretKey | default "url" }}
{{- else }}
{{- "url" }}
{{- end }}
{{- end }}

{{/* Fails rendering on configurations the binary would reject at startup. */}}
{{- define "paindash.validate" -}}
{{- $pgEnv := false }}
{{- $promEnv := false }}
{{- $pomeriumEnv := false }}
{{- $scannerEnv := false }}
{{- range .Values.extraEnv }}
{{- if has .name (list "PAINDASH_SCANNER_URL" "PAINDASH_SCANNER_TOKEN_FILE") }}
{{- $scannerEnv = true }}
{{- end }}
{{- if has .name (list "PAINDASH_DATABASE_URL" "PGHOST") }}
{{- $pgEnv = true }}
{{- end }}
{{- if eq .name "PAINDASH_PROMETHEUS_URL" }}
{{- $promEnv = true }}
{{- end }}
{{- if has .name (list "PAINDASH_POMERIUM_JWKS_URL" "PAINDASH_POMERIUM_AUDIENCE") }}
{{- $pomeriumEnv = true }}
{{- end }}
{{- end }}
{{- if not (or .Values.database.url .Values.database.existingSecret $pgEnv .Values.envFrom) }}
{{- fail "paindash needs PostgreSQL 14+ (none is bundled, demo mode included): set database.url, database.existingSecret, or PG* variables through extraEnv or envFrom" }}
{{- end }}
{{- if not (or .Values.prometheus.url $promEnv .Values.envFrom .Values.demo.enabled) }}
{{- fail "set prometheus.url, or PAINDASH_PROMETHEUS_URL through extraEnv or envFrom: a Prometheus-compatible API with the kube-state-metrics series (or demo.enabled=true)" }}
{{- end }}
{{- if and .Values.prometheus.url $promEnv }}
{{- fail "prometheus.url and PAINDASH_PROMETHEUS_URL in extraEnv are both set: keep one" }}
{{- end }}
{{- if not (has .Values.auth.mode (list "pomerium" "oidc" "local" "disabled")) }}
{{- fail (printf "auth.mode: %q, want \"pomerium\", \"oidc\", \"local\" or \"disabled\"" (toString .Values.auth.mode)) }}
{{- end }}
{{- if and (eq .Values.auth.mode "pomerium") (not (or (and .Values.auth.pomerium.jwksUrl .Values.auth.pomerium.audience) $pomeriumEnv .Values.envFrom)) }}
{{- fail "auth.mode pomerium (the default) needs auth.pomerium.jwksUrl and auth.pomerium.audience; without Pomerium, set auth.mode to oidc, local or disabled" }}
{{- end }}
{{- if and (has .Values.auth.mode (list "oidc" "local")) (not .Values.auth.publicUrl) }}
{{- fail (printf "auth.mode %s needs auth.publicUrl: the URL browsers use, e.g. https://paindash.example.com" .Values.auth.mode) }}
{{- end }}
{{- if and (eq .Values.auth.mode "oidc") (not (and .Values.auth.oidc.issuer .Values.auth.oidc.clientId)) }}
{{- fail "auth.mode oidc needs auth.oidc.issuer and auth.oidc.clientId" }}
{{- end }}
{{- if and (eq .Values.auth.mode "local") (not .Values.auth.local.existingSecret) }}
{{- fail "auth.mode local needs auth.local.existingSecret: a Secret holding the accounts file (paindash hash-password)" }}
{{- end }}
{{- if .Values.networkPolicy.enabled }}
{{- if not .Values.networkPolicy.httpFrom }}
{{- fail "networkPolicy.enabled needs networkPolicy.httpFrom: who may reach the UI, e.g. the namespace of the Ingress controller" }}
{{- end }}
{{- if and .Values.serviceMonitor.enabled (not .Values.networkPolicy.metricsFrom) }}
{{- fail "serviceMonitor.enabled with networkPolicy.enabled needs networkPolicy.metricsFrom: the namespace of Prometheus, or its scrapes are blocked" }}
{{- end }}
{{- end }}
{{- if .Values.scanner.pod.enabled }}
{{- if and (not .Values.scanner.pod.existingSecret) (lt (len .Values.scanner.pod.token) 32) }}
{{- fail "scanner.pod.enabled needs the token that paindash gives its scanner: scanner.pod.existingSecret, or scanner.pod.token, 32 random characters at least (openssl rand -hex 32)" }}
{{- end }}
{{- if $scannerEnv }}
{{- fail "scanner.pod.enabled sets PAINDASH_SCANNER_URL and PAINDASH_SCANNER_TOKEN_FILE: remove them from extraEnv, or the scanner of the chart is deployed for nothing" }}
{{- end }}
{{- if .Values.demo.enabled }}
{{- fail "scanner.pod.enabled with demo.enabled: the demo scans nothing, and a scanner would hold the registry credentials for nothing" }}
{{- end }}
{{- if not .Values.persistence.enabled }}
{{- fail "scanner.pod.enabled needs persistence.enabled for now: a scanner that restarts alone with an empty volume has no vulnerability DB until paindash asks for one, up to an hour later" }}
{{- end }}
{{- end }}
{{- range $class, $level := .Values.exposure.ingressClasses }}
{{- if not (has $level (list "internet" "internal")) }}
{{- fail (printf "exposure.ingressClasses.%s: %q, want \"internet\" or \"internal\"" $class (toString $level)) }}
{{- end }}
{{- end }}
{{- end }}

{{/* Secret with the keys of the session cookies, in the modes that have sessions. */}}
{{- define "paindash.sessionKey" -}}
{{- if has .Values.auth.mode (list "oidc" "local") }}{{ .Values.auth.sessionKey.existingSecret }}{{ end }}
{{- end }}
