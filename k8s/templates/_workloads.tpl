{{- /*
Shared Pod Security Standards (Restricted) and NetworkPolicy helpers for
platform and opt-in module templates in k8s/templates/.
*/ -}}

{{- /* Standard kube-dns UDP+TCP/53 NetworkPolicy egress rule. */ -}}
{{- define "swirl-cloud.dns-egress-rule" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
  ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
{{- end -}}

{{- /* Canonical PSS-restricted container securityContext (drop ALL; readOnlyRootFilesystem defaults true).
Pass `.` for readOnlyRootFilesystem: true, or `(dict "readOnly" false)` for writable root FS. */ -}}
{{- define "swirl-cloud.restricted-container-security-context" -}}
{{- $ro := true -}}
{{- if and (kindIs "map" .) (hasKey . "readOnly") -}}
{{- $ro = .readOnly -}}
{{- end -}}
allowPrivilegeEscalation: false
{{- if $ro }}
readOnlyRootFilesystem: true
{{- end }}
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- /* Canonical PSS-restricted pod securityContext (non-root UID/GID, RuntimeDefault).
Pass a numeric UID/GID (e.g. 999, 10001, 65534), `.` to default to 1000, or a dict
with `uid`, optional `gid` (defaults to uid), and optional `fsGroup` (defaults to gid;
pass `false` to omit fsGroup). */ -}}
{{- define "swirl-cloud.restricted-pod-security-context" -}}
{{- $uid := 1000 -}}
{{- $gid := 1000 -}}
{{- $hasFsGroup := true -}}
{{- $fsGroup := 1000 -}}
{{- if kindIs "map" . -}}
{{- if hasKey . "uid" }}{{ $uid = int .uid }}{{ end -}}
{{- $gid = $uid -}}
{{- if hasKey . "gid" }}{{ $gid = int .gid }}{{ end -}}
{{- $fsGroup = $gid -}}
{{- if hasKey . "fsGroup" -}}
{{- if kindIs "bool" .fsGroup }}{{ $hasFsGroup = .fsGroup }}{{ else }}{{ $fsGroup = int .fsGroup }}{{ end -}}
{{- end -}}
{{- else if or (kindIs "int" .) (kindIs "int64" .) (kindIs "float64" .) -}}
{{- $uid = int . -}}
{{- $gid = $uid -}}
{{- $fsGroup = $uid -}}
{{- end -}}
runAsNonRoot: true
runAsUser: {{ $uid }}
runAsGroup: {{ $gid }}
{{- if $hasFsGroup }}
fsGroup: {{ $fsGroup }}
{{- end }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- /* Standard ClusterSecretStore/vault-backend ExternalSecret spec header. Pass target secret name. */ -}}
{{- define "swirl-cloud.vault-external-secret-spec" -}}
refreshInterval: 1h
secretStoreRef:
  kind: ClusterSecretStore
  name: vault-backend
target:
  name: {{ . }}
  creationPolicy: Owner
{{- end -}}

{{- /* Standard single-host Traefik Ingress spec (TLS + Prefix "/" route).
Pass `(dict "host" $host "tlsSecret" $tlsSecret "service" "svc-name" "port" 8080)`. */ -}}
{{- define "swirl-cloud.traefik-ingress-spec" -}}
ingressClassName: traefik
tls:
  - secretName: {{ .tlsSecret }}
    hosts:
      - {{ .host }}
rules:
  - host: {{ .host }}
    http:
      paths:
        - path: /
          pathType: Prefix
          backend:
            service:
              name: {{ .service }}
              port:
                number: {{ .port }}
{{- end -}}

{{- /* Complete single-host Traefik Ingress resource (websecure + TLS + Prefix "/").
Pass `(dict "name" "app" "namespace" "corp" "host" $host "tlsSecret" $tlsSecret "port" 8080)`
with optional `app` (defaults to `name`), `service` (defaults to `app`),
`middlewares` (Traefik middleware list), and `disableProbes` (true for S3 API ingresses). */ -}}
{{- define "swirl-cloud.traefik-ingress" -}}
{{- $app := .app | default .name -}}
{{- $service := .service | default $app -}}
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {{ .name }}
  namespace: {{ .namespace }}
  labels:
    app: {{ $app }}
  annotations:
{{- if .disableProbes }}
    swirl-cloud.io/availability-probe: "false"
    swirl-cloud.io/page-probe: "off"
{{- end }}
    traefik.ingress.kubernetes.io/router.entrypoints: websecure
    traefik.ingress.kubernetes.io/router.tls: "true"
{{- if .middlewares }}
    traefik.ingress.kubernetes.io/router.middlewares: {{ .middlewares }}
{{- end }}
spec:
{{- include "swirl-cloud.traefik-ingress-spec" (dict "host" .host "tlsSecret" .tlsSecret "service" $service "port" .port) | nindent 2 }}
{{- end -}}

{{- /* Standard cross-namespace Traefik NetworkPolicy ingress rule for a single TCP port.
Pass the numeric target port (e.g. `8080`). */ -}}
{{- define "swirl-cloud.traefik-ingress-rule" -}}
- from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: infra
      podSelector:
        matchLabels:
          app.kubernetes.io/name: traefik
  ports:
    - protocol: TCP
      port: {{ . }}
{{- end -}}

{{- /* NetworkPolicy ingress rule allowing application-tier and corp namespaces on TCP port(s).
Pass a single port (e.g. `6379`) or `(list 6333 6334)`. */ -}}
{{- define "swirl-cloud.app-corp-ingress-rule" -}}
- from:
    - namespaceSelector:
        matchLabels:
          swirl-cloud.io/environment-tier: application
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: corp
  ports:
{{- if kindIs "slice" . }}
{{- range . }}
    - protocol: TCP
      port: {{ . }}
{{- end }}
{{- else }}
    - protocol: TCP
      port: {{ . }}
{{- end }}
{{- end -}}

{{- /* Standard NetworkPolicy TCP egress rule to an `app: <app>` pod (optional cross-namespace).
Pass `(dict "app" "postgresql" "port" 5432)` or include `"namespace" "infra"`. */ -}}
{{- define "swirl-cloud.app-egress-rule" -}}
- to:
{{- if .namespace }}
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ .namespace }}
      podSelector:
        matchLabels:
          app: {{ .app }}
{{- else }}
    - podSelector:
        matchLabels:
          app: {{ .app }}
{{- end }}
  ports:
    - protocol: TCP
      port: {{ .port }}
{{- end -}}

{{- /* Standard NetworkPolicy TCP ingress rule from an `app: <app>` pod (optional cross-namespace).
Pass `(dict "app" "prometheus" "port" 9095)` or include `"namespace" "infra"`. */ -}}
{{- define "swirl-cloud.app-ingress-rule" -}}
- from:
{{- if .namespace }}
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ .namespace }}
      podSelector:
        matchLabels:
          app: {{ .app }}
{{- else }}
    - podSelector:
        matchLabels:
          app: {{ .app }}
{{- end }}
  ports:
    - protocol: TCP
      port: {{ .port }}
{{- end -}}

{{- /* Standard ClusterIP Service (`app: <name>` label & selector).
Single-port: `(dict "name" "svc" "namespace" "corp" "port" 8080)` with optional `portName` (default "http"),
`targetPort` (defaults to `portName`), `partOf`, and `omitType` (omits `type: ClusterIP` when true).
Multi-port: `(dict "name" "svc" "namespace" "infra" "ports" (list "http:8123" "native:9000"))` where each
item is `"name:port"` and `targetPort` equals `name`. */ -}}
{{- define "swirl-cloud.clusterip-service" -}}
apiVersion: v1
kind: Service
metadata:
  name: {{ .name }}
  namespace: {{ .namespace }}
  labels:
    app: {{ .name }}
{{- if .partOf }}
    app.kubernetes.io/part-of: {{ .partOf }}
{{- end }}
spec:
{{- if not .omitType }}
  type: ClusterIP
{{- end }}
  selector:
    app: {{ .name }}
  ports:
{{- if .ports }}
{{- range .ports }}
{{- $p := splitList ":" . }}
    - name: {{ index $p 0 }}
      port: {{ index $p 1 }}
      targetPort: {{ index $p 0 }}
{{- end }}
{{- else }}
{{- $portName := .portName | default "http" }}
{{- $targetPort := .targetPort | default $portName }}
    - name: {{ $portName }}
      port: {{ .port }}
      targetPort: {{ $targetPort }}
{{- end }}
{{- end -}}

{{- /* Standard NetworkPolicy podSelector (`app: <name>`) and Ingress+Egress policyTypes. */ -}}
{{- define "swirl-cloud.app-netpol-header" -}}
podSelector:
  matchLabels:
    app: {{ . }}
policyTypes:
  - Ingress
  - Egress
{{- end -}}

{{- /* Standard platform ServiceAccount (`app: <name>`, `part-of: swirl-cloud`).
Pass `(dict "name" "svc" "namespace" "infra")` with optional `"automount" true` (defaults to false). */ -}}
{{- define "swirl-cloud.service-account" -}}
{{- $automount := false -}}
{{- if hasKey . "automount" }}{{ $automount = .automount }}{{ end -}}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {{ .name }}
  namespace: {{ .namespace }}
  labels:
    app: {{ .name }}
    app.kubernetes.io/part-of: swirl-cloud
automountServiceAccountToken: {{ $automount }}
{{- end -}}

{{- /* Standard HTTP readinessProbe + livenessProbe pair sharing path/port/timeout.
Pass `(dict "path" "/health" "readinessDelay" 15 "livenessDelay" 30)` with optional
`port` (default "http"), `readinessPeriod` (default 15), `livenessPeriod` (default 20),
and `timeout` (default 5). */ -}}
{{- define "swirl-cloud.http-probes" -}}
{{- $port := .port | default "http" -}}
{{- $rPeriod := .readinessPeriod | default 15 -}}
{{- $lPeriod := .livenessPeriod | default 20 -}}
{{- $timeout := .timeout | default 5 -}}
readinessProbe:
  httpGet:
    path: {{ .path }}
    port: {{ $port }}
  initialDelaySeconds: {{ .readinessDelay }}
  periodSeconds: {{ $rPeriod }}
  timeoutSeconds: {{ $timeout }}
livenessProbe:
  httpGet:
    path: {{ .path }}
    port: {{ $port }}
  initialDelaySeconds: {{ .livenessDelay }}
  periodSeconds: {{ $lPeriod }}
  timeoutSeconds: {{ $timeout }}
{{- end -}}

{{- /* Standard ReadWriteOnce StatefulSet volumeClaimTemplate item.
Pass `(dict "name" "data" "storageClass" $sc "size" $sz)`. */ -}}
{{- define "swirl-cloud.rwo-claim-template" -}}
- metadata:
    name: {{ .name }}
  spec:
    storageClassName: {{ .storageClass }}
    accessModes:
      - ReadWriteOnce
    resources:
      requests:
        storage: {{ .size }}
{{- end -}}

{{- /* Vault-backed ExternalSecret resource.
Pass `(dict "name" ... "namespace" ... "app" ... "remoteKey" ...)` with either
single-key `"secretKey"` + `"property"` or multi-key `"keys" (list "secretKey:property" ...)`,
plus optional `"syncWave"` and `"partOf"`. */ -}}
{{- define "swirl-cloud.vault-external-secret" -}}
{{- $remoteKey := .remoteKey -}}
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: {{ .name }}
  namespace: {{ .namespace }}
{{- if .syncWave }}
  annotations:
    argocd.argoproj.io/sync-wave: {{ .syncWave | quote }}
{{- end }}
  labels:
    app: {{ .app }}
{{- if .partOf }}
    app.kubernetes.io/part-of: {{ .partOf }}
{{- end }}
spec:
{{- include "swirl-cloud.vault-external-secret-spec" .name | nindent 2 }}
  data:
{{- if .keys }}
{{- range .keys }}
{{- $parts := splitList ":" . }}
    - secretKey: {{ index $parts 0 }}
      remoteRef:
        key: {{ $remoteKey }}
        property: {{ index $parts 1 }}
{{- end }}
{{- else }}
    - secretKey: {{ .secretKey }}
      remoteRef:
        key: {{ $remoteKey }}
        property: {{ .property }}
{{- end }}
{{- end -}}

{{- /* Standard PodDisruptionBudget resource.
Pass `(dict "name" ... "namespace" ... "minAvailable" 1)` plus optional
`"labelKey"` (default "app"), `"labelValue"` (default .name), `"app"`, `"partOf"`. */ -}}
{{- define "swirl-cloud.pdb" -}}
{{- $labelKey := .labelKey | default "app" -}}
{{- $labelValue := .labelValue | default .name -}}
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: {{ .name }}
  namespace: {{ .namespace }}
{{- if or .app .partOf }}
  labels:
{{- if .app }}
    app: {{ .app }}
{{- end }}
{{- if .partOf }}
    app.kubernetes.io/part-of: {{ .partOf }}
{{- end }}
{{- end }}
spec:
  minAvailable: {{ .minAvailable }}
  selector:
    matchLabels:
      {{ $labelKey }}: {{ $labelValue }}
{{- end -}}
