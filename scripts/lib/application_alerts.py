"""Alert rules an application ships in its own repository (TODO §46,
application-owned alerts), checked before onboarding publishes them to the
platform's Prometheus.

An application's rules may read only its own namespaces: every series selector
in every expression must match `namespace` exactly ("apps") or with an
alternation of exact names ("apps|apps-shop-int"). Only alerting rules are
accepted, each with the `owner: application` and `severity` labels, a summary,
a description and an https runbook link. Labels and annotations may template
only the alert's value and labels; expressions may not hold comments. Every rule
gets `application: <name>`, so Alertmanager can route it to the application's
owner.
"""
import re
from urllib.parse import urlparse

import yaml

AGGREGATIONS = {"sum", "min", "max", "avg", "count", "stddev", "stdvar", "topk", "bottomk", "quantile",
                "count_values", "group", "limitk", "limit_ratio"}
KEYWORDS = {"by", "without", "on", "ignoring", "group_left", "group_right", "bool", "offset", "and", "or", "unless",
            "atan2", "inf", "nan", "start", "end"}
LABEL_LISTS = {"by", "without", "on", "ignoring", "group_left", "group_right"}
IDENT = re.compile(r"[A-Za-z_:][A-Za-z0-9_:]*")
NAMESPACE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_NUM_TOKEN_RE = re.compile(r"\d[0-9a-zA-Z_.]*", re.ASCII)
ALERT = re.compile(r"[A-Z][A-Za-z0-9]{2,80}")
# The only templates a label or annotation may use: the alert's own value and
# labels. Anything else (query, a range, a pipeline) could read other series.
TEMPLATE = re.compile(r"\{\{ *(?:\$value(?: *\| *(?:humanize|humanizePercentage|humanizeDuration|humanize1024"
                      r'|printf "%(?:\.[0-9])?[dfg]"))?'
                      r"|\$labels\.[A-Za-z_][A-Za-z0-9_]*) *\}\}")
# A matcher of a {…} list, read as its label and operator, then its quoted value.
MATCHER_LABEL = re.compile(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!=|!~|=)\s*")
MATCHER_VALUE = re.compile(r'("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`)\s*(,|$)')


class AlertRulesError(Exception):
    pass


def _skip_string(text, i):
    quote = text[i]
    i += 1
    while i < len(text) and text[i] != quote:
        i += 2 if text[i] == "\\" and quote != "`" else 1
    if i >= len(text):
        raise AlertRulesError("an expression has an unterminated string")
    return i + 1


def _block(text, i, opening, closing):
    """End index (exclusive) of the bracketed block starting at text[i]."""
    depth = 0
    while i < len(text):
        char = text[i]
        if char in "\"'`":
            i = _skip_string(text, i)
            continue
        if char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise AlertRulesError(f"an expression has an unbalanced {opening}")


def matchers(block):
    """[(label, operator, value)] of a {…} matcher list."""
    found, inner = [], block[1:-1]
    position = 0
    while position < len(inner):
        if not inner[position:].strip():
            break
        match = MATCHER_LABEL.match(inner, position)
        value = match and MATCHER_VALUE.match(inner, match.end())
        if not value:
            raise AlertRulesError(f"unreadable matchers {block}")
        found.append((match.group(1), match.group(2), value.group(1)[1:-1]))
        position = value.end()
    return found


def _word(expr, i, found):
    """Read the identifier at expr[i], adding it to found when it names a series; returns the index after it."""
    word = IDENT.match(expr, i).group(0)
    end = i + len(word)
    rest = expr[end:].lstrip()
    after = end + (len(expr[end:]) - len(rest))
    if word in LABEL_LISTS and rest.startswith("("):
        return _block(expr, after, "(", ")")
    if word in KEYWORDS or word in AGGREGATIONS or rest.startswith("("):
        return end
    if word == "offset" or (i > 0 and expr[:i].rstrip().endswith("offset")):
        return end
    if rest.startswith("{"):
        close = _block(expr, after, "{", "}")
        found.append((word, matchers(expr[after:close])))
        return close
    found.append((word, []))
    return end


def selectors(expr):
    """Every series selector of a PromQL expression: (metric or None, [matchers])."""
    found, i = [], 0
    while i < len(expr):
        char = expr[i]
        if char in "\"'`":
            i = _skip_string(expr, i)
        elif char == "[":
            i = _block(expr, i, "[", "]")
        elif char == "{":
            end = _block(expr, i, "{", "}")
            found.append((None, matchers(expr[i:end])))
            i = end
        elif IDENT.match(expr, i) and (i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] in "_.")):
            i = _word(expr, i, found)
        elif char.isdigit():
            match = _NUM_TOKEN_RE.match(expr, i)
            i += len(match.group(0))
        else:
            i += 1
    return found


def namespaces_of(matcher_list):
    """The namespaces a selector is limited to, or None when it is not limited."""
    for label, operator, value in matcher_list:
        if label != "namespace":
            continue
        if operator == "=" and NAMESPACE.fullmatch(value):
            return {value}
        if operator == "=~" and value and all(NAMESPACE.fullmatch(part) for part in value.split("|")):
            return set(value.split("|"))
    return None


def balanced(expr):
    depth, i = 0, 0
    while i < len(expr):
        if expr[i] in "\"'`":
            i = _skip_string(expr, i)
            continue
        depth += {"(": 1, ")": -1}.get(expr[i], 0)
        if depth < 0:
            return False
        i += 1
    return depth == 0


def no_comments(expr):
    """PromQL comments run to the end of the line; the selector scan does not
    read them, so a comment could hide an expression from it."""
    i = 0
    while i < len(expr):
        if expr[i] in "\"'`":
            i = _skip_string(expr, i)
            continue
        if expr[i] == "#":
            raise AlertRulesError("expressions may not contain comments (#)")
        i += 1


def check_templates(alert, values):
    for key, value in values.items():
        if not isinstance(value, str):
            raise AlertRulesError(f"{alert}: {key} must be text")
        rest = TEMPLATE.sub("", value)
        if "{{" in rest or "}}" in rest:
            raise AlertRulesError(f"{alert}: {key} may template only {{{{ $value }}}} and {{{{ $labels.<name> }}}}")


def check_expression(expr, allowed):
    no_comments(expr)
    if not balanced(expr):
        raise AlertRulesError("an expression has unbalanced parentheses")
    found = selectors(expr)
    if not found:
        raise AlertRulesError(f"expression reads no series: {expr.strip()[:80]}")
    for metric, matcher_list in found:
        limited = namespaces_of(matcher_list)
        name = metric or "{...}"
        if limited is None:
            raise AlertRulesError(f"{name} is not limited to the application's namespaces (namespace=\"...\")")
        if not limited.issubset(allowed):
            raise AlertRulesError(f"{name} reads namespaces {', '.join(sorted(limited - allowed))} outside the application's")
        if any(label == "__name__" for label, _, _ in matcher_list):
            raise AlertRulesError(f"{name} selects series by __name__")


def check_labels(alert, labels, annotations, application):
    if labels.get("owner") != "application" or labels.get("severity") not in ("warning", "critical"):
        raise AlertRulesError(f"{alert}: needs owner: application and severity: warning or critical")
    if "application" in labels and labels["application"] != application:
        raise AlertRulesError(f"{alert}: the application label belongs to the platform")
    runbook = str(annotations.get("runbook_url", "")).strip()
    parsed_runbook = urlparse(runbook)
    if (parsed_runbook.scheme != "https" or not parsed_runbook.hostname
            or parsed_runbook.username or parsed_runbook.password
            or any(c.isspace() for c in runbook)
            or not annotations.get("summary") or not annotations.get("description")):
        raise AlertRulesError(f"{alert}: needs summary, description and an https runbook_url")


def checked_rule(rule, names, application, allowed):
    """The rule labelled with its application; adds its alert name to names."""
    if not isinstance(rule, dict) or "alert" not in rule or "record" in rule:
        raise AlertRulesError("only alerting rules are accepted")
    if set(rule) - {"alert", "expr", "for", "keep_firing_for", "labels", "annotations"}:
        raise AlertRulesError(f"{rule.get('alert')}: unknown fields")
    alert = rule["alert"]
    if not isinstance(alert, str) or not ALERT.fullmatch(alert) or alert in names:
        raise AlertRulesError(f"{alert}: alert names are unique CamelCase words")
    names.add(alert)
    labels, annotations = rule.get("labels") or {}, rule.get("annotations") or {}
    check_labels(alert, labels, annotations, application)
    if not isinstance(rule.get("expr"), str):
        raise AlertRulesError(f"{alert}: expr must be text")
    check_templates(alert, labels)
    check_templates(alert, annotations)
    try:
        check_expression(rule["expr"], allowed)
    except AlertRulesError as error:
        raise AlertRulesError(f"{alert}: {error}") from None
    return {**rule, "labels": {**labels, "application": application}}


def validate(text, application, namespaces):
    """The rules file normalized for publication, or AlertRulesError naming the first problem."""
    allowed = set(namespaces)
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise AlertRulesError(f"the rules file is not YAML: {error}") from None
    if not isinstance(document, dict) or set(document) != {"groups"} or not isinstance(document["groups"], list) or not document["groups"]:
        raise AlertRulesError("the rules file needs a non-empty groups list and nothing else")
    names, groups = set(), []
    for group in document["groups"]:
        if not isinstance(group, dict) or set(group) - {"name", "interval", "rules"} or not isinstance(group.get("rules"), list):
            raise AlertRulesError("each group takes name, rules and optionally interval")
        rules = [checked_rule(rule, names, application, allowed) for rule in group["rules"]]
        groups.append({**group, "name": f"applications.{application}.{group.get('name', 'alerts')}", "rules": rules})
    return yaml.safe_dump({"groups": groups}, sort_keys=False)
