"""Keep secrets on the CI runner.

Everything sent to the model endpoint is built from drift items, so this module
makes those items safe before they leave the machine:

redact_state     Replaces every value that Terraform marks sensitive
                 (before_sensitive / after_sensitive in plan JSON), plus every
                 value under a secret-looking attribute name, with a token like
                 "<redacted:1a2b3c4d>". Tokens come from an HMAC keyed with a
                 random per-run secret that never leaves the process: equal
                 values get equal tokens, so a changed password still shows up
                 as drift, but tokens cannot be reversed, brute-forced from a
                 dictionary without the key, or linked across runs.

render_hcl       Renders a (redacted) state as HCL in the same layout the
                 training data uses, so agent.py never has to read .tf files
                 (which can hold hard-coded secrets and unrelated resources).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from typing import Any

SECRET_KEY_PATTERN = re.compile(
    r"pass(word|wd|phrase)?$|secret|token|private_key|access_key|api_key|credential|"
    r"connection_string|user_data|certificate_body|_pem$|^key_material$",
    re.IGNORECASE,
)
_RUN_KEY = secrets.token_bytes(32)


def _token(value: Any, key: bytes) -> str:
    digest = hmac.new(key, json.dumps(value, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    return f"<redacted:{digest[:8]}>"


def _is_secret_key(name: Any) -> bool:
    return isinstance(name, str) and bool(SECRET_KEY_PATTERN.search(name))


def redact_state(value: Any, sensitive: Any = None, *, key: bytes = _RUN_KEY) -> Any:
    """Return a copy of value with sensitive leaves replaced by HMAC tokens.

    `sensitive` mirrors value's shape the way Terraform's *_sensitive maps do:
    `true` marks that whole subtree sensitive, nested dicts/lists mark parts.
    """
    if sensitive is True:
        return _token(value, key)
    if isinstance(value, dict):
        sens = sensitive if isinstance(sensitive, dict) else {}
        out = {}
        for k, v in value.items():
            if _is_secret_key(k) and v not in (None, "", [], {}):
                out[k] = _token(v, key)
            else:
                out[k] = redact_state(v, sens.get(k), key=key)
        return out
    if isinstance(value, list):
        sens = sensitive if isinstance(sensitive, list) else []
        return [redact_state(v, sens[i] if i < len(sens) else None, key=key) for i, v in enumerate(value)]
    return value


# --------------------------------------------------------------------------- #
# HCL rendering in the dataset's layout
# --------------------------------------------------------------------------- #
def _scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    return json.dumps(str(v))


def _render(v: Any, indent: int) -> list[str]:
    """Lines for a value whose opening is already on the caller's line."""
    pad = "  " * indent
    if isinstance(v, dict):
        if not v:
            return ["{}"]
        lines = ["{"]
        for k, sub in v.items():
            body = _render(sub, indent + 1)
            lines.append(f"{pad}  {k} = {body[0]}")
            lines.extend(body[1:])
        lines.append(f"{pad}}}")
        return lines
    if isinstance(v, list):
        if not v:
            return ["[]"]
        lines = ["["]
        for i, item in enumerate(v):
            body = _render(item, indent + 1)
            comma = "," if i < len(v) - 1 else ""
            lines.append(f"{pad}  {body[0]}" + (comma if len(body) == 1 else ""))
            lines.extend(body[1:-1])
            if len(body) > 1:
                lines.append(body[-1] + comma)
        lines.append(f"{pad}]")
        return lines
    return [_scalar(v)]


def render_hcl(resource_type: str, name: str, state: dict) -> str:
    body = _render(state, 0)
    return "\n".join([f'resource "{resource_type}" "{name}" {body[0]}', *body[1:]]) + "\n"
