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
Pass a numeric UID/GID (e.g. 999, 10001, 65534) or `.` to default to 1000. */ -}}
{{- define "swirl-cloud.restricted-pod-security-context" -}}
{{- $uid := 1000 -}}
{{- if or (kindIs "int" .) (kindIs "int64" .) (kindIs "float64" .) -}}
{{- $uid = int . -}}
{{- end -}}
runAsNonRoot: true
runAsUser: {{ $uid }}
runAsGroup: {{ $uid }}
fsGroup: {{ $uid }}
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
