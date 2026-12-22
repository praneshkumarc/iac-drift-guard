"""Turn a refresh-only Terraform plan into drift items for agent.py.

    terraform plan -refresh-only -input=false -lock=false -out=drift.tfplan
    terraform show -json drift.tfplan > drift_plan.json
    python action/capture_drift.py drift_plan.json drift_input.json

or let it run the plan itself (the plan files only ever live in a temp dir):

    python action/capture_drift.py --tf-dir infra/prod drift_input.json

Each entry in the plan's `resource_drift` becomes one item:
  declared_state = change.before  (state Terraform last applied from your code)
  observed_state = change.after   (what the provider reads back now)

Real provider states carry dozens of attributes. To stay close to the size and
shape of the training data, only top-level attributes that changed are kept,
plus a few identifying ones. Note that real provider schemas differ from the
dataset's normalized schema (e.g. S3 encryption lives in a separate resource),
so expect weaker model accuracy here until you add real-plan training rows.

Secrets: `terraform show -json` prints sensitive values in plain text. Every
item is redacted here (see redact.py) using the union of before_sensitive and
after_sensitive, plus secret-looking attribute names, BEFORE it is written out.
declared_hcl is rendered from the redacted declared state, never read from .tf
files. Delete drift_plan.json and the binary plan after running this.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from drift_core import tf_bin  # noqa: E402
from redact import redact_state, render_hcl  # noqa: E402

KEEP_ALWAYS = ("name", "bucket", "function_name", "identifier", "tags", "tags_all")  # tags_all: default_tags


def trim(before: dict, after: dict) -> tuple[dict, dict]:
    keys = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
    keys |= {k for k in KEEP_ALWAYS if k in before or k in after}
    return ({k: before[k] for k in sorted(keys) if k in before},
            {k: after[k] for k in sorted(keys) if k in after})


def union_mask(a: Any, b: Any) -> Any:
    """Combine two *_sensitive masks: a path is sensitive if either side says so."""
    if a is True or b is True:
        return True
    if isinstance(a, dict) or isinstance(b, dict):
        a = a if isinstance(a, dict) else {}
        b = b if isinstance(b, dict) else {}
        return {k: union_mask(a.get(k), b.get(k)) for k in set(a) | set(b)}
    if isinstance(a, list) or isinstance(b, list):
        a = a if isinstance(a, list) else []
        b = b if isinstance(b, list) else []
        return [union_mask(a[i] if i < len(a) else None, b[i] if i < len(b) else None)
                for i in range(max(len(a), len(b)))]
    return None


_IAM_GRAMMAR = {"version", "id", "statement", "sid", "effect", "principal", "notprincipal",
                "action", "notaction", "resource", "notresource", "condition"}
_IAM_LIST_KEYS = {"action", "notaction", "resource", "notresource"}


def _normalize_policy_doc(doc: Any) -> Any:
    """Lowercase IAM grammar keys and list-wrap Action/Resource (same meaning in IAM).

    Only grammar keys are touched: Condition operators and keys (aws:SourceIp)
    are case-sensitive and kept as they are.
    """
    if isinstance(doc, list):
        return [_normalize_policy_doc(x) for x in doc]
    if not isinstance(doc, dict):
        return doc
    out = {}
    for k, v in doc.items():
        lk = k.lower() if k.lower() in _IAM_GRAMMAR else k
        if lk == "condition":
            out[lk] = v
        elif lk in _IAM_LIST_KEYS and not isinstance(v, list):
            out[lk] = [v]
        elif lk == "statement":
            out[lk] = _normalize_policy_doc(v if isinstance(v, list) else [v])
        else:
            out[lk] = _normalize_policy_doc(v) if lk in _IAM_GRAMMAR else v
    return out


def parse_policy_documents(resource_type: str, state: dict) -> dict:
    """Turn JSON policy-document strings into objects so drift has real paths.

    A provider stores IAM policies as one JSON string, so a widened permission
    showed up as "policy modified" and the model could not target the statement
    (it took 3 turns on LocalStack). For aws_iam_policy the statements are lifted
    to a top-level `statement` list with lowercase keys: the exact shape the model
    was trained on (`statement[0].action`). Other policy documents (bucket
    policies, assume_role_policy) are parsed where they are.
    """
    out = dict(state)
    for k, v in state.items():
        if not (isinstance(v, str) and v.lstrip().startswith("{") and "Statement" in v):
            continue
        try:
            doc = json.loads(v)
        except json.JSONDecodeError:
            continue
        doc = _normalize_policy_doc(doc)
        if resource_type == "aws_iam_policy" and k == "policy" and "statement" in doc:
            del out[k]
            out["statement"] = doc["statement"]
        else:
            out[k] = doc
    return out


def canon(v: Any) -> Any:
    """Treat null, {} and [] as the same "unset" value and drop unset attributes.

    The AWS provider flips attributes such as `tags` between null and {} on
    refresh; without this, every resource shows up as drifted (observed on
    LocalStack with provider 6.x on a freshly applied stack).
    """
    if isinstance(v, dict):
        out = {k: c for k, x in v.items() if (c := canon(x)) is not None}
        return out or None
    if isinstance(v, list):
        return [canon(x) for x in v] or None  # keep positions: indexes are drift paths
    return v


def align(declared: Any, observed: Any) -> Any:
    """Reorder observed lists to line up with declared by content, recursively.

    Providers return set-valued attributes (security group rules, ACL grants) in
    their own order. On LocalStack a new world-open rule came back at ingress[0],
    pushing the declared rule to [1], so the diff looked like "rule 0 modified +
    rule 1 added" and the model targeted the wrong rule. Elements equal to a
    declared element take that element's position; changed elements fill the
    remaining positions in order; extra observed elements go last (= "added").
    """
    if isinstance(declared, dict) and isinstance(observed, dict):
        return {k: align(declared[k], v) if k in declared else v for k, v in observed.items()}
    if not (isinstance(declared, list) and isinstance(observed, list)):
        return observed
    pool = list(observed)
    slots: list[Any] = []
    for d in declared:
        if d in pool:
            pool.remove(d)
            slots.append(("same", d))
        else:
            slots.append(("open", d))
    out = []
    for kind, d in slots:
        if kind == "same":
            out.append(d)
        elif pool:
            out.append(align(d, pool.pop(0)))
    return out + pool


# Deprecated aws_s3_bucket attributes that provider >= 4 manages in separate
# resources (aws_s3_bucket_acl, _versioning, ...). They mirror those resources'
# drift, so drop them unless the bucket's own configuration sets them.
S3_BUCKET_MIRRORS = {
    "acl", "grant", "versioning", "server_side_encryption_configuration", "logging",
    "lifecycle_rule", "website", "cors_rule", "object_lock_configuration", "policy",
    "replication_configuration", "request_payer", "acceleration_status",
}

# Same pattern elsewhere: attributes that mirror policies/rules managed by their
# own resources (aws_iam_role_policy, aws_iam_role_policy_attachment, ...).
# Seen on real AWS: a fresh stack reported aws_iam_role.inline_policy "added".
MIRRORED_ATTRIBUTES = {
    "aws_s3_bucket": S3_BUCKET_MIRRORS,
    "aws_iam_role": {"inline_policy", "managed_policy_arns"},
    "aws_iam_user": {"inline_policy"},
}

# Out-of-band deletions of these resources switch a security control off.
SECURITY_CONTROL_TYPES = {
    "aws_flow_log": "reenable_flow_logs",
    "aws_s3_bucket_server_side_encryption_configuration": "reenable_encryption",
    "aws_s3_bucket_versioning": "reenable_versioning",
    "aws_s3_bucket_public_access_block": "restore_public_access_block",
    "aws_cloudtrail": "restore_audit_logging",
    "aws_guardduty_detector": "restore_threat_detection",
    "aws_config_configuration_recorder": "restore_config_recording",
    "aws_kms_key": "restore_kms_key",
}


def configured_keys(plan: dict) -> dict[str, set]:
    """Map resource address (instance keys stripped) -> attributes set in config."""
    out: dict[str, set] = {}

    def walk(module: dict, prefix: str) -> None:
        for r in module.get("resources", []):
            out[prefix + r["address"]] = set(r.get("expressions", {}))
        for name, call in module.get("module_calls", {}).items():
            walk(call.get("module", {}), f"{prefix}module.{name}.")

    walk(plan.get("configuration", {}).get("root_module", {}), "")
    return out


def _config_address(address: str) -> str:
    return re.sub(r"\[[^\]]*\]", "", address)


def deleted_item(rd: dict, before: dict, mask: Any) -> dict:
    d = canon(redact_state(before, mask)) or {}
    rtype = rd["type"]
    return {
        "address": rd["address"],
        "resource_type": rtype,
        "resource_name": rd.get("name", ""),
        "deleted": True,
        "suggested_action": SECURITY_CONTROL_TYPES.get(rtype, "recreate_resource"),
        "security_control": rtype in SECURITY_CONTROL_TYPES,
        "declared_hcl": render_hcl(rtype, rd.get("name", "this"), d),
        "declared_state": d,
        "observed_state": {},
    }


def drift_items(plan: dict) -> list[dict]:
    items = []
    config = configured_keys(plan)
    for rd in plan.get("resource_drift", []):
        ch = rd.get("change", {})
        before, after = ch.get("before"), ch.get("after")
        mask = union_mask(ch.get("before_sensitive"), ch.get("after_sensitive"))
        if isinstance(before, dict) and after is None:
            items.append(deleted_item(rd, before, mask))  # deleted out-of-band
            continue
        if not isinstance(before, dict) or not isinstance(after, dict):
            continue
        if rd["type"] in MIRRORED_ATTRIBUTES:
            keep = config.get(_config_address(rd["address"]), set())
            drop = MIRRORED_ATTRIBUTES[rd["type"]] - keep
            before = {k: v for k, v in before.items() if k not in drop}
            after = {k: v for k, v in after.items() if k not in drop}
        rtype = rd["type"]
        b = canon(parse_policy_documents(rtype, redact_state(before, mask))) or {}
        a = align(b, canon(parse_policy_documents(rtype, redact_state(after, mask))) or {})
        d, o = trim(b, a)
        if d == o:
            continue  # only null <-> empty churn: not drift
        items.append({
            "address": rd["address"],
            "resource_type": rd["type"],
            "resource_name": rd.get("name", ""),
            "declared_hcl": render_hcl(rd["type"], rd.get("name", "this"), d),
            "declared_state": d,
            "observed_state": o,
        })
    return items


def refresh_only_plan(tf_dir: Path) -> dict:
    """Run a read-only refresh plan in an initialized root module and return `terraform show -json`.

    -refresh-only never proposes changes to infrastructure and -lock=false avoids writing a
    state lock, so a read-only role is enough. The binary plan and its JSON hold sensitive
    values in plain text, so both stay in a temp dir that is removed before this returns.
    """
    tf = tf_bin()
    if not (tf_dir / ".terraform").exists():
        raise RuntimeError(f"{tf_dir} is not initialized: run `{tf} -chdir={tf_dir} init` first")
    with tempfile.TemporaryDirectory(prefix="drift-") as tmp:
        plan_file = Path(tmp) / "drift.tfplan"
        p = subprocess.run([tf, "plan", "-refresh-only", "-input=false", "-lock=false", "-no-color",
                            f"-out={plan_file}"], cwd=tf_dir, capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError((p.stderr or p.stdout).strip())
        s = subprocess.run([tf, "show", "-json", str(plan_file)], cwd=tf_dir, capture_output=True, text=True)
        if s.returncode != 0:
            raise RuntimeError((s.stderr or s.stdout).strip())
        return json.loads(s.stdout)


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 3 and args[0] == "--tf-dir":
        try:
            plan = refresh_only_plan(Path(args[1]))
        except RuntimeError as e:
            print(f"terraform failed:\n{e}", file=sys.stderr)
            return 3
        out = args[2]
    elif len(args) == 2:
        plan = json.loads(Path(args[0]).read_text(encoding="utf-8"))
        out = args[1]
    else:
        print(__doc__, file=sys.stderr)
        return 2
    items = drift_items(plan)
    Path(out).write_text(json.dumps(items, indent=2), encoding="utf-8")
    print(f"{len(items)} drifted resource(s) -> {out}")
    deleted = sum(1 for i in items if i.get("deleted"))
    if deleted:
        print(f"  of which {deleted} deleted outside Terraform (reported by rule, not the model)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
