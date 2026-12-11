{{- /*
Prometheus recording rules generated from files/configuration-exceptions.yaml: the
Trivy findings each entry accepts, until the end of its review day (UTC). The
pss-baseline and cis-kubernetes checks (files/compliance-controls.yaml) subtract
swirl_cloud:trivy_config_audit_accepted (workloads), swirl_cloud:trivy_rbac_assessment_accepted
(Roles) and swirl_cloud:trivy_clusterrole_accepted (ClusterRoles, by report name).
*/ -}}
{{- define "swirl-cloud.configuration-exception-rule-groups" -}}
{{- $file := .Files.Get "files/configuration-exceptions.yaml" | fromYaml -}}
{{- $reports := $file.reports | default dict -}}
{{- $rules := list -}}
{{- range $entry := ($file.exceptions | default list) -}}
{{- /* An explicit UTC offset keeps the epoch independent of the renderer's time zone. */ -}}
{{- $until := add (printf "%sT00:00:00Z" $entry.review_by | toDate "2006-01-02T15:04:05Z07:00" | unixEpoch) 86400 -}}
{{- $current := printf "and on () (vector(time()) < %d)" $until -}}
{{- $labels := dict "exception" $entry.id "owner" $entry.owner "review_by" $entry.review_by -}}
{{- $checks := list -}}
{{- range $check := ($entry.checks | default list) -}}
{{- $checks = append $checks (printf "AVD-%s" $check) -}}
{{- end -}}
{{- if eq $entry.kind "ClusterRole" -}}
{{- $names := list -}}
{{- range $name := $entry.names -}}
{{- if regexMatch "^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$" $name -}}
{{- $names = append $names (printf "clusterrole-%s" $name) -}}
{{- else if hasKey $reports $name -}}
{{- $names = append $names (get $reports $name) -}}
{{- else -}}
{{- fail (printf "files/configuration-exceptions.yaml: %s needs its Trivy report name under reports" $name) -}}
{{- end -}}
{{- end -}}
{{- $expr := printf "max by (name) (trivy_clusterrole_clusterrbacassessments{name=~\"%s\"})\n%s" (join "|" $names) $current -}}
{{- $rules = append $rules (dict "record" "swirl_cloud:trivy_clusterrole_accepted" "expr" $expr "labels" $labels) -}}
{{- else if eq $entry.kind "Role" -}}
{{- $selector := printf "exported_namespace=\"%s\",resource_kind=\"Role\",resource_name=~\"%s\",rbac_assessment_id=~\"%s\"" $entry.namespace (join "|" $entry.names) (join "|" $checks) -}}
{{- $expr := printf "max by (exported_namespace, resource_kind, resource_name, rbac_assessment_id) (trivy_rbacassessments_info{%s})\n%s" $selector $current -}}
{{- $rules = append $rules (dict "record" "swirl_cloud:trivy_rbac_assessment_accepted" "expr" $expr "labels" $labels) -}}
{{- else if eq $entry.kind "*" -}}
{{- /* A rule-wide acceptance (the validator admits only the user and group ID checks):
     every workload, in every namespace. */ -}}
{{- $expr := printf "max by (exported_namespace, resource_kind, resource_name, config_audit_id) (trivy_configaudits_info{config_audit_id=~\"%s\"})\n%s" (join "|" $checks) $current -}}
{{- $rules = append $rules (dict "record" "swirl_cloud:trivy_config_audit_accepted" "expr" $expr "labels" $labels) -}}
{{- else -}}
{{- /* Trivy scans a Deployment's ReplicaSets, named <deployment>-<pod template hash>. */ -}}
{{- $kind := $entry.kind -}}
{{- $names := printf "(%s)" (join "|" $entry.names) -}}
{{- if eq $kind "Deployment" -}}
{{- $kind = "ReplicaSet" -}}
{{- $names = printf "%s-[a-z0-9]+" $names -}}
{{- end -}}
{{- $selector := printf "exported_namespace=\"%s\",resource_kind=\"%s\",resource_name=~\"%s\",config_audit_id=~\"%s\"" $entry.namespace $kind $names (join "|" $checks) -}}
{{- $expr := printf "max by (exported_namespace, resource_kind, resource_name, config_audit_id) (trivy_configaudits_info{%s})\n%s" $selector $current -}}
{{- $rules = append $rules (dict "record" "swirl_cloud:trivy_config_audit_accepted" "expr" $expr "labels" $labels) -}}
{{- end -}}
{{- end -}}
{{- if $rules -}}
{{- toYaml (list (dict "name" "swirl-cloud.configuration-exceptions" "rules" $rules)) -}}
{{- end -}}
{{- end -}}
