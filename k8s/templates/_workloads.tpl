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

{{- /* Canonical PSS-restricted container securityContext (read-only root FS, drop ALL). */ -}}
{{- define "swirl-cloud.restricted-container-security-context" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- /* Canonical PSS-restricted pod securityContext (non-root UID/GID 1000, RuntimeDefault). */ -}}
{{- define "swirl-cloud.restricted-pod-security-context" -}}
runAsNonRoot: true
runAsUser: 1000
runAsGroup: 1000
fsGroup: 1000
seccompProfile:
  type: RuntimeDefault
{{- end -}}
