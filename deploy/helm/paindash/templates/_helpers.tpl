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

{{/* "true" when the scanners have a pod of their own: not for a demo, which scans nothing. */}}
{{- define "paindash.scannerPod" -}}
{{- if and .Values.scanner.pod.enabled (not .Values.demo.enabled) }}true{{ end }}
{{- end }}

{{/* Name of what the scanner has of its own, within 63 characters too. */}}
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
{{- /* The published chart knows the digest of its own version, and of no other tag. */}}
{{- $own := ternary "" (index (.Chart.Annotations | default dict) "paindash/image-digest") (not (empty .Values.image.tag)) }}
{{- with .Values.image.digest | default $own }}
{{- printf "%s:%s@%s" $.Values.image.repository $tag . }}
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
{{/*
The ConfigMap of the access policy: the one of the chart for auth.access.bindings,
or an existing one. Empty without a policy.
*/}}
{{- define "paindash.accessConfigMap" -}}
{{- /* No auth.access at all in the values of a release of before, kept by --reuse-values. */ -}}
{{- $access := .Values.auth.access | default dict -}}
{{- if $access.existingConfigMap -}}
{{ $access.existingConfigMap }}
{{- else if $access.bindings -}}
{{ include "paindash.fullname" . }}-access
{{- end -}}
{{- end }}

{{- define "paindash.validate" -}}
{{- /* Up to 0.9.0 the digest of the image was a default of values.yaml, that --reuse-values keeps. Before 0.9.0, the values know no setting of 0.9.0. */}}
{{- $reused := not (or (hasKey .Values.auth "access") (hasKey .Values.auth "tokenGroupsMaxAge")) }}
{{- /* The digests of 0.8.0 and 0.9.0 under the tag of this version: kept that way too, or pinned in the values as the install guide shows. */}}
{{- $pinned := and (eq (.Values.image.tag | default .Chart.AppVersion | toString) .Chart.AppVersion) (has (toString .Values.image.digest) (list
  "sha256:67678f2abc8a3471e16d79aeeb444a822314822b4af391f0134548687dd29ce3"
  "sha256:51a001c3c2c9c0b03c8c489ff870011dcb3bd0d47532685b7263ded8eb6b078f")) }}
{{- if and .Values.image.digest (or $reused $pinned) }}
{{- fail "image.digest is the one of an older release, kept by --reuse-values or pinned in your values: the pods would go on running that image. Upgrade with your values file (-f values.yaml) or with --reset-then-reuse-values, without image.digest and image.tag" }}
{{- end }}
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
{{- fail "paindash needs PostgreSQL 15+ (none is bundled, demo mode included): set database.url, database.existingSecret, or PG* variables through extraEnv or envFrom" }}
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
{{- $access := .Values.auth.access | default dict }}
{{- if and $access.bindings $access.existingConfigMap }}
{{- fail "auth.access.bindings and auth.access.existingConfigMap are both set: the policy is in the values, or in a ConfigMap of yours" }}
{{- end }}
{{- if include "paindash.accessConfigMap" . }}
{{- if or .Values.auth.allowedGroups .Values.auth.editorGroups }}
{{- fail "auth.access replaces auth.allowedGroups and auth.editorGroups: remove them, and give their groups a binding (role fixer for the allowed groups, editor for the editor groups)" }}
{{- end }}
{{- if eq .Values.auth.mode "disabled" }}
{{- fail "auth.access needs to know who asks: not with auth.mode disabled" }}
{{- end }}
{{- range .Values.extraEnv }}
{{- if has .name (list "PAINDASH_ACCESS_FILE" "PAINDASH_ALLOWED_GROUPS" "PAINDASH_EDITOR_GROUPS") }}
{{- fail (printf "the chart sets PAINDASH_ACCESS_FILE for auth.access, which replaces the lists of groups: remove %s from extraEnv" .name) }}
{{- end }}
{{- end }}
{{- end }}
{{- if .Values.networkPolicy.enabled }}
{{- if not .Values.networkPolicy.httpFrom }}
{{- fail "networkPolicy.enabled needs networkPolicy.httpFrom: who may reach the UI, e.g. the namespace of the Ingress controller" }}
{{- end }}
{{- if and .Values.serviceMonitor.enabled (not .Values.networkPolicy.metricsFrom) }}
{{- fail "serviceMonitor.enabled with networkPolicy.enabled needs networkPolicy.metricsFrom: the namespace of Prometheus, or its scrapes are blocked" }}
{{- end }}
{{- end }}
{{- if and .Values.scanner.pod.token (lt (len .Values.scanner.pod.token) 32) }}
{{- fail "scanner.pod.token: 32 random characters at least (openssl rand -hex 32); left empty, the chart makes one" }}
{{- end }}
{{- if include "paindash.scannerPod" . }}
{{- if $scannerEnv }}
{{- fail "the chart sets PAINDASH_SCANNER_URL and PAINDASH_SCANNER_TOKEN_FILE for the scanner it deploys: remove them from extraEnv, or set scanner.pod.enabled=false for a scanner of your own" }}
{{- end }}
{{- /* What a mere upgrade would break without a word. */}}
{{- range .Values.extraEnv }}
{{- if or (has .name (list "PAINDASH_SYFT" "PAINDASH_GRYPE" "PAINDASH_PULL_SECRET" "PAINDASH_ECR_REGISTRIES" "PAINDASH_REGISTRY_PRIVATE_HOSTS" "PAINDASH_GRYPE_DB_URL" "DOCKER_CONFIG")) (hasPrefix "SYFT_" .name) (hasPrefix "GRYPE_" .name) (hasPrefix "XDG_" .name) }}
{{- fail (printf "extraEnv sets %s, a setting of syft and grype, which run in a pod of their own: move it to scanner.pod.extraEnv, or set scanner.pod.enabled=false to keep them beside paindash" .name) }}
{{- end }}
{{- /* Both pods need the same: only the values give it to both. */}}
{{- if eq .name "PAINDASH_UPSTREAM_PACKAGES" }}
{{- fail "extraEnv sets PAINDASH_UPSTREAM_PACKAGES, which paindash and its scanner must both have, or the scanner refuses to work: set scanner.upstreamPackages instead" }}
{{- end }}
{{- if eq .name "PAINDASH_REGISTRY_ALLOW" }}
{{- fail "extraEnv sets PAINDASH_REGISTRY_ALLOW, which the scanner would not have, and it is the one that holds the registry credentials: set registry.allow instead" }}
{{- end }}
{{- end }}
{{- $role := "eks.amazonaws.com/role-arn" }}
{{- if and .Values.registry.ecrRegistries .Values.scanner.pod.serviceAccount.create (hasKey .Values.serviceAccount.annotations $role) (not (hasKey .Values.scanner.pod.serviceAccount.annotations $role)) }}
{{- fail "registry.ecrRegistries: the images are pulled by the pod of the scanner, with its own ServiceAccount: give scanner.pod.serviceAccount.annotations the eks.amazonaws.com/role-arn of a role that pulls from ECR (or a ServiceAccount of yours: scanner.pod.serviceAccount.create=false and its name), or set scanner.pod.enabled=false to keep syft and grype beside paindash" }}
{{- end }}
{{- else if not .Values.demo.enabled }}
{{- /* A scanner of one's own, asked as until 0.7.1: paindash would not start. A demo asks none. */}}
{{- range .Values.extraEnv }}
{{- if and (eq .name "PAINDASH_SCANNER_URL") (hasPrefix "http://" (lower (toString (default "" .value)))) }}
{{- fail (printf "extraEnv sets PAINDASH_SCANNER_URL to %s: a scanner listens with TLS, on port 8443 unless its PAINDASH_SCANNER_LISTEN says otherwise. Upgrade it too, and set its https:// URL, with the same token" .value) }}
{{- end }}
{{- end }}
{{- end }}
{{- range $class, $level := .Values.exposure.ingressClasses }}
{{- if not (has $level (list "internet" "internal")) }}
{{- fail (printf "exposure.ingressClasses.%s: %q, want \"internet\" or \"internal\"" $class (toString $level)) }}
{{- end }}
{{- end }}
{{- range $class, $level := .Values.exposure.gatewayClasses }}
{{- if not (has $level (list "internet" "internal")) }}
{{- fail (printf "exposure.gatewayClasses.%s: %q, want \"internet\" or \"internal\"" $class (toString $level)) }}
{{- end }}
{{- end }}
{{- end }}

{{/* Secret with the keys of the session cookies, in the modes that have sessions. */}}
{{- define "paindash.sessionKey" -}}
{{- if has .Values.auth.mode (list "oidc" "local") }}{{ .Values.auth.sessionKey.existingSecret }}{{ end }}
{{- end }}
