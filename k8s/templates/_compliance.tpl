{{- /*
Prometheus recording rules generated from files/compliance-controls.yaml.
swirl_cloud_compliance_check_status: 2 passing, 1 no evidence, 0 failing.
swirl_cloud_compliance_check_info{proves}: "tool" when the check shows only that a tool
runs (proves: tool in the catalog), else "control".
swirl_cloud_compliance_attestation_status, for each control without checks: 2 while
every duty it names (config/control-calendar.yaml) was done within its period
(swirl_cloud_duty_* from the control planes), else 1, not proven.
The aggregations, the drift alert and the standing per-check alerts are static rules
in files/prometheus/rules.yaml.
*/ -}}
{{- define "swirl-cloud.compliance-rule-groups" -}}
{{- $catalog := .Files.Get "files/compliance-controls.yaml" | fromYaml -}}
{{- if not $catalog.controls -}}
{{- fail "files/compliance-controls.yaml must define controls" -}}
{{- end -}}
{{- $rules := list -}}
{{- range $control := $catalog.controls -}}
{{- $automated := "false" -}}
{{- range $check := ($control.checks | default list) -}}
{{- $automated = "true" -}}
{{- $expr := printf "(count(%s) > 0) * 0\nor (count(%s) > 0) * 0 + 2\nor vector(1)" $check.failing $check.present -}}
{{- $rules = append $rules (dict "record" "swirl_cloud_compliance_check_status" "expr" $expr "labels" (dict "control" $control.id "check" $check.id)) -}}
{{- $proves := $check.proves | default "control" -}}
{{- if not (has $proves (list "control" "tool")) -}}
{{- fail (printf "compliance check %s: proves must be control or tool" $check.id) -}}
{{- end -}}
{{- $rules = append $rules (dict "record" "swirl_cloud_compliance_check_info" "expr" "vector(1)" "labels" (dict "control" $control.id "check" $check.id "proves" $proves)) -}}
{{- end -}}
{{- $rules = append $rules (dict "record" "swirl_cloud_compliance_control_info" "expr" "vector(1)" "labels" (dict "control" $control.id "title" $control.title "automated" $automated)) -}}
{{- if eq $automated "false" -}}
{{- $attested := "vector(1)" -}}
{{- with $control.duties -}}
{{- $selector := printf "duty=~\"%s\"" (join "|" .) -}}
{{- $current := printf "(time() - max by (duty) (swirl_cloud_duty_last_done_timestamp_seconds{%s} > 0))\n  < on (duty) max by (duty) (swirl_cloud_duty_period_seconds{%s})" $selector $selector -}}
{{- $attested = printf "(count(\n  %s\n) == %d) * 0 + 2\nor vector(1)" $current (len .) -}}
{{- end -}}
{{- $rules = append $rules (dict "record" "swirl_cloud_compliance_attestation_status" "expr" $attested "labels" (dict "control" $control.id)) -}}
{{- end -}}
{{- range $framework, $requirements := $control.frameworks -}}
{{- range $requirement := $requirements -}}
{{- $rules = append $rules (dict "record" "swirl_cloud_compliance_requirement" "expr" "vector(1)" "labels" (dict "control" $control.id "framework" $framework "requirement" (toString $requirement))) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- toYaml (list (dict "name" "swirl-cloud.compliance-evidence" "rules" $rules)) -}}
{{- end -}}
