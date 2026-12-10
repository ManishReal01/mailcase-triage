"""Bounded, redacted header observations. Never a verifier."""
import re

_AUTH_NAME = re.compile(r"([A-Za-z0-9][A-Za-z0-9.-]{0,252})(?:[ \t]+[0-9]{1,3})?")
_RESULT = re.compile(r"^(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy)(?=\s|$)", re.I)
_MAX_HEADERS = 12
_MAX_FIELD = 4096

def _segments(value):
    """Split only at top-level semicolons; mask comments and quoted strings."""
    items, fragment = [], []
    depth = 0
    quoted = escaped = False
    for char in value:
        if escaped:
            escaped = False
        elif char == "\\" and (depth or quoted):
            escaped = True
        elif quoted:
            if char == '"':
                quoted = False
        elif depth:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        elif char == '"':
            quoted = True
            fragment.append("?")
        elif char == "(":
            depth = 1
            fragment.append(" ")
        elif char == ")":
            return []
        elif char == ";":
            items.append("".join(fragment).strip())
            fragment = []
        else:
            fragment.append(char)
    return [] if depth or quoted or escaped else items + ["".join(fragment).strip()]

def summarize_authentication(fields, normalize_host, defang):
    checks = []
    skipped = max(0, len(fields) - _MAX_HEADERS)
    for field in fields[:_MAX_HEADERS]:
        raw = str(field)
        segments = _segments(raw) if len(raw) <= _MAX_FIELD else []
        name = _AUTH_NAME.fullmatch(segments[0]) if len(segments) > 1 else None
        host = normalize_host(name[1]) if name else None
        if not host:
            skipped += 1
            continue
        if len(segments) > 33:
            skipped += 1
            continue
        claims = {}
        for segment in segments[1:]:
            match = _RESULT.match(segment)
            if match:
                method, status = (x.lower() for x in match.groups())
                if status not in claims.setdefault(method, []):
                    claims[method].append(status)
        checks.append({"reported_by": defang(host), "claims": claims})
    return checks, skipped
