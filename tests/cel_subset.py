"""A small evaluator for the subset of CEL the platform's admission policies use,
so tests can run a ValidatingAdmissionPolicy against sample objects without a
Kubernetes API server.

Supported: string, integer, boolean and null literals; lists; `object`,
`oldObject`, `request` and `variables`; field access, indexing and `in`;
`! && || == != < <= > >= + - ?:`; `has(a.b.c)`; `size(x)`; `dyn(x)`; the list macros
`all exists filter map` and `join`; and the string
methods `lowerAscii startsWith endsWith contains matches substring split`. Anything
else raises CelError, as does reading a missing field, like CEL itself. The
policies were also checked once with cel-go (Kubernetes' own CEL library); this
keeps the checks running in the repository's validation, which has no Go.
"""
import re

TOKEN = re.compile(r"""\s*(?:(?P<number>\d+)|(?P<string>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")|"""
                   r"""(?P<name>[A-Za-z_][A-Za-z0-9_]*)|(?P<op>&&|\|\||==|!=|<=|>=|[!<>+\-?:.,()\[\]]))""")


MACROS = ("all", "exists", "filter", "map")


class CelError(Exception):
    pass


STRING_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"'}


def unescape_string(raw):
    def replace(match):
        escaped = match.group(1)
        if escaped in STRING_ESCAPES:
            return STRING_ESCAPES[escaped]
        if escaped.startswith("u") and len(escaped) == 5:
            return chr(int(escaped[1:], 16))
        if escaped.startswith("x") and len(escaped) == 3:
            return chr(int(escaped[1:], 16))
        return "\\" + escaped
    return re.sub(r"\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", replace, raw)


def re2_anchor_end(pattern):
    """Replace unescaped $ outside [...] character classes with \\Z (RE2 semantics)."""
    out, in_class, index = [], False, 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\" and index + 1 < len(pattern):
            out.append(pattern[index:index + 2])
            index += 2
            continue
        if char == "[" and not in_class:
            in_class = True
            out.append(char)
        elif char == "]" and in_class:
            in_class = False
            out.append(char)
        elif char == "$" and not in_class:
            out.append(r"\Z")
        else:
            out.append(char)
        index += 1
    return "".join(out)


def cel_equal(left, right):
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return left == right


def tokens(text):
    position, found = 0, []
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = TOKEN.match(text, position)
        if not match:
            raise CelError(f"cannot read {text[position:position + 20]!r}")
        position = match.end()
        kind = match.lastgroup
        value = match.group(kind)
        if kind == "string":
            value = unescape_string(value[1:-1])
        elif kind == "number":
            value = int(value)
        found.append((kind, value))
    return found + [("end", None)]


class Parser:
    def __init__(self, text):
        self.items, self.index = tokens(text), 0

    def peek(self, value=None):
        kind, current = self.items[self.index]
        return current if value is None else (kind in ("op", "name") and current == value)

    def take(self, value=None):
        kind, current = self.items[self.index]
        if value is not None and current != value:
            raise CelError(f"expected {value!r}, found {current!r}")
        self.index += 1
        return kind, current

    def parse(self):
        node = self.ternary()
        if self.items[self.index][0] != "end":
            raise CelError(f"unexpected {self.peek()!r}")
        return node

    def ternary(self):
        condition = self.binary(0)
        if self.peek("?"):
            self.take("?")
            yes = self.ternary()
            self.take(":")
            return ("?", condition, yes, self.ternary())
        return condition

    LEVELS = [("||",), ("&&",), ("==", "!=", "<", "<=", ">", ">=", "in"), ("+", "-")]

    def binary(self, level):
        if level == len(self.LEVELS):
            return self.unary()
        node = self.binary(level + 1)
        while self.items[self.index][0] in ("op", "name") and self.peek() in self.LEVELS[level]:
            _, operator = self.take()
            node = (operator, node, self.binary(level + 1))
        return node

    def unary(self):
        if self.peek("!"):
            self.take()
            return ("not", self.unary())
        if self.peek("-"):
            self.take()
            return ("neg", self.unary())
        return self.postfix()

    def arguments(self):
        self.take("(")
        values = []
        while not self.peek(")"):
            values.append(self.ternary())
            if not self.peek(")"):
                self.take(",")
        self.take(")")
        return values

    def postfix(self):
        node = self.primary()
        while True:
            if self.peek("."):
                self.take()
                kind, name = self.take()
                if kind != "name":
                    raise CelError(f"expected field name, found {name!r}")
                if name in MACROS and self.peek("("):
                    self.take("(")
                    var_kind, variable = self.take()
                    if var_kind != "name":
                        raise CelError(f"expected macro variable name, found {variable!r}")
                    self.take(",")
                    body = self.ternary()
                    self.take(")")
                    node = ("macro", node, name, variable, body)
                else:
                    node = ("call", node, name, self.arguments()) if self.peek("(") else ("field", node, name)
            elif self.peek("["):
                self.take()
                key = self.ternary()
                self.take("]")
                node = ("index", node, key)
            else:
                return node

    def primary(self):
        kind, value = self.take()
        if kind in ("number", "string"):
            return ("literal", value)
        if kind == "op" and value == "(":
            node = self.ternary()
            self.take(")")
            return node
        if kind == "op" and value == "[":
            values = []
            while not self.peek("]"):
                values.append(self.ternary())
                if not self.peek("]"):
                    self.take(",")
            self.take("]")
            return ("list", values)
        if kind == "name":
            if value in ("true", "false", "null"):
                return ("literal", {"true": True, "false": False, "null": None}[value])
            if self.peek("("):
                return ("function", value, self.arguments())
            return ("name", value)
        raise CelError(f"unexpected {value!r}")


def field(target, name):
    if not isinstance(target, dict) or name not in target:
        raise CelError(f"no such key: {name}")
    return target[name]


def evaluate(node, scope):
    kind = node[0]
    if kind == "literal":
        return node[1]
    if kind == "list":
        return [evaluate(item, scope) for item in node[1]]
    if kind == "name":
        if node[1] not in scope:
            raise CelError(f"undeclared reference to {node[1]}")
        return scope[node[1]]
    if kind == "field":
        return field(evaluate(node[1], scope), node[2])
    if kind == "index":
        target, key = evaluate(node[1], scope), evaluate(node[2], scope)
        if isinstance(target, list):
            if not isinstance(key, int) or isinstance(key, bool) or key < 0 or key >= len(target):
                raise CelError(f"index out of range: {key!r}")
            return target[key]
        return field(target, key)
    if kind == "macro":
        items, name, variable, body = evaluate(node[1], scope), node[2], node[3], node[4]
        if not isinstance(items, list):
            raise CelError(f"{name}() needs a list")
        results = [evaluate(body, {**scope, variable: item}) for item in items]
        if name == "all":
            return all(truth(result) for result in results)
        if name == "exists":
            return any(truth(result) for result in results)
        if name == "filter":
            return [item for item, result in zip(items, results) if truth(result)]
        return results
    if kind == "?":
        return evaluate(node[2] if truth(evaluate(node[1], scope)) else node[3], scope)
    if kind == "not":
        return not truth(evaluate(node[1], scope))
    if kind == "neg":
        return -evaluate(node[1], scope)
    if kind == "||":
        return truth(evaluate(node[1], scope)) or truth(evaluate(node[2], scope))
    if kind == "&&":
        return truth(evaluate(node[1], scope)) and truth(evaluate(node[2], scope))
    if kind == "function":
        name, arguments = node[1], node[2]
        if name == "has":
            (target,) = arguments
            if target[0] == "field" and target[1][0] == "function" and target[1][1] == "dyn":
                target = ("field", target[1][2][0], target[2])
            if target[0] != "field":
                raise CelError("has() needs a field selection")
            parent = evaluate(target[1], scope)
            return isinstance(parent, dict) and target[2] in parent
        if name == "size":
            return len(evaluate(arguments[0], scope))
        if name == "dyn":
            return evaluate(arguments[0], scope)
        raise CelError(f"unsupported function {name}")
    if kind == "call":
        target, name = evaluate(node[1], scope), node[2]
        values = [evaluate(item, scope) for item in node[3]]
        if name == "join" and isinstance(target, list) and all(isinstance(item, str) for item in target):
            return (values[0] if values else "").join(target)
        if not isinstance(target, str):
            raise CelError(f"{name}() needs a string")
        methods = {"lowerAscii": lambda: target.lower(), "startsWith": lambda: target.startswith(values[0]),
                   "endsWith": lambda: target.endswith(values[0]), "contains": lambda: values[0] in target,
                   # RE2, as in Kubernetes: $ is the end of the text, not also before a final newline.
                   "matches": lambda: re.search(re2_anchor_end(values[0]), target) is not None,
                   "substring": lambda: target[values[0]:values[1] if len(values) > 1 else None],
                   "split": lambda: target.split(values[0])}
        if name not in methods:
            raise CelError(f"unsupported method {name}")
        return methods[name]()
    left, right = evaluate(node[1], scope), evaluate(node[2], scope)
    operations = {"==": lambda: cel_equal(left, right), "!=": lambda: not cel_equal(left, right), "<": lambda: left < right,
                  "<=": lambda: left <= right, ">": lambda: left > right, ">=": lambda: left >= right,
                  "+": lambda: left + right, "-": lambda: left - right, "in": lambda: left in right}
    return operations[kind]()


def truth(value):
    if not isinstance(value, bool):
        raise CelError(f"expected a boolean, found {value!r}")
    return value


def matches(policy, obj, old=None, request=None):
    """Whether the policy applies at all: every matchCondition holds (admit
    evaluates only the validations)."""
    scope = {"object": obj, "oldObject": old, "request": request or {}, "variables": {}}
    return all(truth(evaluate(Parser(condition["expression"]).parse(), scope))
               for condition in policy["spec"].get("matchConditions", []))


def admit(policy, obj, old=None, request=None):
    """(allowed, message): the policy's validations in order, as Kubernetes runs
    them with failurePolicy Fail (an evaluation error refuses)."""
    spec = policy["spec"]
    scope = {"object": obj, "oldObject": old, "request": request or {}, "variables": {}}
    try:
        for variable in spec.get("variables", []):
            scope["variables"][variable["name"]] = evaluate(Parser(variable["expression"]).parse(), scope)
    except CelError as error:
        return False, f"error: {error}"
    for validation in spec["validations"]:
        try:
            if not truth(evaluate(Parser(validation["expression"]).parse(), scope)):
                if "messageExpression" in validation:
                    return False, evaluate(Parser(validation["messageExpression"]).parse(), scope)
                return False, validation.get("message", "")
        except CelError as error:
            return False, f"error: {error}"
    return True, ""
