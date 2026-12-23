{{/* SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
*/}}

{{/* Publishing sets appVersion to the tag of the image of the same commit. */}}
{{- define "zapp.tag" -}}
{{- required "image.tag is required: only a published chart names its image" (.Values.image.tag | default .Chart.AppVersion) }}
{{- end }}

{{- define "zapp.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "zapp.selectorLabels" . }}
{{- /* The tag without a digest (tag@sha256:...), which is no valid label value. */}}
app.kubernetes.io/version: {{ regexReplaceAll "@.*$" (include "zapp.tag" .) "" | trunc 63 | trimSuffix "-" | trimSuffix "." | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "zapp.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
