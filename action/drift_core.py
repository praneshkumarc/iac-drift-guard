"""Shared, dependency-free core used by data prep, the agent, the verifier and eval.

Everything the model is trained on and everything the agent sends at inference
time goes through build_user_message / SYSTEM_PROMPT here, so the two can never
drift apart.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import re
from pathlib import Path
from typing import Any

SYSTEM_PROMPT = (
    "You are an IaC drift reconciliation engine. Given a resource_type, declared "
    "Terraform HCL, declared_state and observed_state, return ONLY a JSON object "
    "with keys: drift_cause, drift_diff, reconciliation, risk. "
    "drift_diff is a list of {path, change, declared?, observed?} entries; "
    "risk is {category, severity}; reconciliation is "
    "{action, target_path, reason, hcl_patch}."
)

RESPONSE_KEYS = ("drift_cause", "drift_diff", "reconciliation", "risk")
RECONCILIATION_KEYS = ("action", "target_path", "reason", "hcl_patch")
RISK_CATEGORIES = ("security", "cost", "availability", "compliance")
SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

LABEL_SPACE_PATH = Path(__file__).with_name("label_space.json")


# --------------------------------------------------------------------------- #
# Prompt construction
# --------------------------------------------------------------------------- #
def build_user_message(
    resource_type: str,
    declared_hcl: str,
    declared_state: Any,
    observed_state: Any,
) -> str:
    return json.dumps(
        {
            "resource_type": resource_type,
            "declared_hcl": declared_hcl,
            "declared_state": declared_state,
            "observed_state": observed_state,
        },
        sort_keys=True,
    )


def build_messages(item: dict) -> list[dict]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": build_user_message(
                item.get("resource_type", ""),
                item.get("declared_hcl", ""),
                item["declared_state"],
                item["observed_state"],
            ),
        },
    ]


def extract_json(text: str) -> dict:
    """Parse the model reply, tolerating ``` fences and leading/trailing chatter."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[1] if "\n" in cleaned else ""
        cleaned = cleaned.rsplit("```", 1)[0].strip()
    try:
        obj = json.loads(cleaned)
    except json.JSONDecodeError:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start == -1 or end <= start:
            raise
        obj = json.loads(cleaned[start : end + 1])
    if not isinstance(obj, dict):
        raise json.JSONDecodeError("top-level JSON value is not an object", cleaned, 0)
    return obj


def salvage_report(text: str) -> dict | None:
    """Recover drift_cause / reconciliation / risk from a reply whose JSON is broken.

    The model sometimes corrupts the long, deeply nested drift_diff it copies back
    (seen on a two-grant S3 ACL). The diff is computed in code anyway, so the
    fields that matter are parsed individually and drift_diff is left empty.
    Returns None unless all three are recovered intact.
    """
    dec = json.JSONDecoder()
    out: dict = {"drift_diff": []}
    for key in ("drift_cause", "reconciliation", "risk"):
        i = text.rfind(f'"{key}"')
        if i == -1:
            return None
        j = text.find(":", i + len(key) + 2)
        if j == -1:
            return None
        k = j + 1
        while k < len(text) and text[k] in " \t\r\n":
            k += 1
        try:
            out[key], _ = dec.raw_decode(text, k)
        except json.JSONDecodeError:
            return None
    if not isinstance(out["reconciliation"], dict) or not isinstance(out["risk"], dict):
        return None
    return out


# --------------------------------------------------------------------------- #
# Deterministic drift diff (reproduces all 3,000 dataset labels exactly)
# --------------------------------------------------------------------------- #
def compute_diff(declared: Any, observed: Any, path: str = "") -> list[dict]:
    out: list[dict] = []
    if isinstance(declared, dict) and isinstance(observed, dict):
        for k in sorted(set(declared) | set(observed)):
            p = f"{path}.{k}" if path else str(k)
            if k not in observed:
                out.append({"path": p, "change": "removed", "declared": declared[k]})
            elif k not in declared:
                out.append({"path": p, "change": "added", "observed": observed[k]})
            else:
                out += compute_diff(declared[k], observed[k], p)
    elif isinstance(declared, list) and isinstance(observed, list):
        for i in range(max(len(declared), len(observed))):
            p = f"{path}[{i}]"
            if i >= len(observed):
                out.append({"path": p, "change": "removed", "declared": declared[i]})
            elif i >= len(declared):
                out.append({"path": p, "change": "added", "observed": observed[i]})
            else:
                out += compute_diff(declared[i], observed[i], p)
    elif declared != observed:
        out.append({"path": path, "change": "modified", "declared": declared, "observed": observed})
    return out


def normalize_diff(diff: Any) -> list[str]:
    """Order-insensitive canonical form for comparing two diffs."""
    if not isinstance(diff, list):
        return []
    return sorted(json.dumps(e, sort_keys=True) for e in diff)


# --------------------------------------------------------------------------- #
# Path helpers: "spec.containers[0].security_context" -> ["spec","containers",0,...]
# --------------------------------------------------------------------------- #
_TOKEN = re.compile(r"([^.\[\]]+)|\[(\d+)\]")


def tf_bin() -> str:
    """The Terraform-compatible CLI to run: $DRIFT_TF_BIN, else terraform, else tofu (OpenTofu)."""
    chosen = os.environ.get("DRIFT_TF_BIN")
    if chosen:
        return chosen
    if shutil.which("terraform") is None and shutil.which("tofu") is not None:
        return "tofu"
    return "terraform"


def parse_path(path: str) -> list[str | int]:
    parts: list[str | int] = []
    for name, idx in _TOKEN.findall(path or ""):
        parts.append(int(idx) if idx else name)
    return parts


def get_path(obj: Any, parts: list[str | int]) -> tuple[bool, Any]:
    cur = obj
    for p in parts:
        if isinstance(p, int) and isinstance(cur, list) and 0 <= p < len(cur):
            cur = cur[p]
        elif isinstance(p, str) and isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return False, None
    return True, cur


# A trailing Python-style range, e.g. "ingress[1:3]" = ingress[1] and ingress[2].
# On held-out data the model used this for several elements added together.
_RANGE = re.compile(r"^(?P<base>.+)\[(?P<lo>\d*):(?P<hi>\d*)\]$")


def split_range(target: str) -> tuple[str, int, int | None] | None:
    m = _RANGE.match(target or "")
    if not m:
        return None
    lo = int(m["lo"]) if m["lo"] else 0
    hi = int(m["hi"]) if m["hi"] else None
    if hi is not None and hi <= lo:
        return None
    return m["base"], lo, hi


def expand_target(target: str, declared: Any = None, observed: Any = None) -> list[str]:
    """Concrete element paths for a range target (open end = longest list)."""
    rng = split_range(target)
    if rng is None:
        return [target]
    base, lo, hi = rng
    if hi is None:
        parts = parse_path(base)
        lengths = [len(v) for ok, v in (get_path(declared, parts), get_path(observed, parts))
                   if ok and isinstance(v, list)]
        hi = max(lengths, default=lo)
    return [f"{base}[{i}]" for i in range(lo, hi)]


def path_covers(target: str, path: str) -> bool:
    if target == "":
        return True
    rng = split_range(target)
    if rng is not None:
        base, lo, hi = rng
        m = re.match(re.escape(base) + r"\[(\d+)\]", path)
        return bool(m) and lo <= int(m.group(1)) and (hi is None or int(m.group(1)) < hi)
    return path == target or path.startswith(target + ".") or path.startswith(target + "[")


def apply_reconciliation(declared: Any, observed: Any, target_path: str) -> Any:
    """Return observed state with the subtree at target_path reverted to declared.

    Declared state is authoritative in this dataset, so "reconcile" means put the
    declared value back (or delete what drift added). A range target reverts each
    element, highest index first so deletions don't shift the ones still to do.
    """
    if split_range(target_path) is not None:
        post = observed
        for t in reversed(expand_target(target_path, declared, observed)):
            post = apply_reconciliation(declared, post, t)
        return copy.deepcopy(post)
    parts = parse_path(target_path)
    if not parts:
        return copy.deepcopy(declared)
    post = copy.deepcopy(observed)
    found, value = get_path(declared, parts)

    parent_parts, leaf = parts[:-1], parts[-1]
    ok, parent = get_path(post, parent_parts)
    if not ok:
        # Build the missing parent chain from declared so the revert can land.
        if not found:
            return post
        cur = post
        for i, p in enumerate(parent_parts):
            nxt = parent_parts[i + 1] if i + 1 < len(parent_parts) else leaf
            empty: Any = [] if isinstance(nxt, int) else {}
            if isinstance(p, int) and isinstance(cur, list):
                while len(cur) <= p:
                    cur.append(copy.deepcopy(empty))
                cur = cur[p]
            elif isinstance(p, str) and isinstance(cur, dict):
                cur = cur.setdefault(p, empty)
            else:
                return post
        parent = cur

    if found:
        if isinstance(leaf, int) and isinstance(parent, list):
            while len(parent) <= leaf:
                parent.append(None)
            parent[leaf] = copy.deepcopy(value)
        elif isinstance(leaf, str) and isinstance(parent, dict):
            parent[leaf] = copy.deepcopy(value)
    else:
        if isinstance(leaf, int) and isinstance(parent, list) and leaf < len(parent):
            del parent[leaf]
        elif isinstance(leaf, str) and isinstance(parent, dict):
            parent.pop(leaf, None)
    return post


# --------------------------------------------------------------------------- #
# Label space (generated from the training split)
# --------------------------------------------------------------------------- #
def load_label_space(path: Path | None = None) -> dict | None:
    p = path or LABEL_SPACE_PATH
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))
