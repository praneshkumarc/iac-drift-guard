"""Deterministic verifiers.

Two independent layers:

verify_report      Checks a model drift report against ground truth that code can
                   compute: schema, label vocabulary, target_path coverage of the
                   recomputed diff (the model's own diff is scored, not gated),
                   and OPA guardrails on the state you get
                   after applying the proposed reconciliation. Needs only `opa`.

verify_terraform   For a real Terraform root module: init + validate, and with
                   run_plan, plan -> show -json -> OPA on the plan. Needs
                   `terraform` and `opa` (and cloud creds when run_plan is on).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from normalize import ACTION_FORMAT, normalize_action
from drift_core import (
    tf_bin,
    RECONCILIATION_KEYS,
    RESPONSE_KEYS,
    RISK_CATEGORIES,
    SEVERITIES,
    apply_reconciliation,
    compute_diff,
    normalize_diff,
    parse_path,
    path_covers,
)

STATE_QUERY = "data.drift.state.deny"
BENIGN_QUERY = "data.drift.transition.benign"
PLAN_QUERY = "data.terraform.deny"

# Real AWS provider splits some dataset resource types into several resources.
# Their drift uses the parent's action vocabulary, which keeps the allowed list
# the model is shown short (3 actions, not all 16).
RESOURCE_TYPE_ALIASES = {
    "aws_s3_bucket_acl": "aws_s3_bucket",
    "aws_s3_bucket_versioning": "aws_s3_bucket",
    "aws_s3_bucket_server_side_encryption_configuration": "aws_s3_bucket",
    "aws_security_group_rule": "aws_security_group",
    "aws_vpc_security_group_ingress_rule": "aws_security_group",
    "aws_vpc_security_group_egress_rule": "aws_security_group",
}


@dataclass
class VerifyResult:
    ok: bool
    stage: str
    message: str
    details: dict = field(default_factory=dict)


def _run(cmd: list[str], cwd: Path | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env)


# --------------------------------------------------------------------------- #
# OPA
# --------------------------------------------------------------------------- #
class OpaError(RuntimeError):
    pass


def opa_deny(policy_dir: Path, input_doc: Any, query: str) -> list[str]:
    """Evaluate a `deny` set and return its messages.

    We deliberately do NOT use `--fail-defined`: parsing the JSON result tells a
    policy violation (non-empty set) apart from a broken policy or missing
    binary (OpaError), which an exit code alone cannot.
    """
    if shutil.which("opa") is None:
        raise OpaError("`opa` binary not found on PATH")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(input_doc, f)
        input_path = f.name
    try:
        proc = _run(
            ["opa", "eval", "--format", "json", "-d", str(Path(policy_dir).resolve()),
             "-i", input_path, query]
        )
    finally:
        os.unlink(input_path)
    if proc.returncode != 0:
        raise OpaError((proc.stderr or proc.stdout).strip())
    payload = json.loads(proc.stdout or "{}")
    results = payload.get("result") or []
    if not results:  # rule undefined in this package -> no denies
        return []
    value = results[0]["expressions"][0]["value"]
    if not isinstance(value, list):
        return [str(value)]
    return sorted(value, key=lambda v: json.dumps(v, sort_keys=True))


# --------------------------------------------------------------------------- #
# Layer 1: model report verification
# --------------------------------------------------------------------------- #
def verify_report(
    report: dict,
    *,
    resource_type: str,
    declared_state: Any,
    observed_state: Any,
    label_space: dict | None = None,
    policy_dir: Path | None = None,
) -> VerifyResult:
    missing = [k for k in RESPONSE_KEYS if k not in report]
    if missing:
        return VerifyResult(False, "schema", f"missing top-level keys: {missing}")

    risk = report["risk"]
    if not isinstance(risk, dict):
        return VerifyResult(False, "schema", "risk must be an object {category, severity}")
    if risk.get("category") not in RISK_CATEGORIES:
        return VerifyResult(False, "schema", f"risk.category must be one of {list(RISK_CATEGORIES)}")
    if risk.get("severity") not in SEVERITIES:
        return VerifyResult(False, "schema", f"risk.severity must be one of {list(SEVERITIES)}")

    rec = report["reconciliation"]
    if not isinstance(rec, dict) or any(not isinstance(rec.get(k), str) for k in RECONCILIATION_KEYS):
        return VerifyResult(
            False, "schema", f"reconciliation must be an object with string keys {list(RECONCILIATION_KEYS)}"
        )

    action_note: dict = {}
    if label_space:
        causes = label_space.get("drift_causes", [])
        if causes and report["drift_cause"] not in causes:
            return VerifyResult(False, "labels", f"unknown drift_cause {report['drift_cause']!r}; expected one of {causes}")
        by_type = label_space.get("actions_by_resource_type", {})
        known = by_type.get(resource_type) or by_type.get(RESOURCE_TYPE_ALIASES.get(resource_type, ""))
        if known:
            # Map the model's wording onto the vocabulary in code (normalize.py)
            # instead of spending a generation turn on it.
            canonical = normalize_action(rec["action"], rec["target_path"], known)
            if canonical is None:
                return VerifyResult(
                    False, "labels", f"action {rec['action']!r} is not valid for {resource_type}; expected one of {known}"
                )
            if canonical != rec["action"]:
                action_note = {"proposed_action": rec["action"], "action": canonical}
        elif resource_type:
            # A resource type the dataset never covers has no vocabulary to map onto;
            # forcing one (e.g. a disabled KMS key -> reenable_encryption) is wrong.
            # Accept a well-formed action and mark it out-of-vocabulary.
            if not ACTION_FORMAT.match(rec["action"]):
                return VerifyResult(False, "labels", f"action {rec['action']!r} must be snake_case like verb_object")
            action_note = {"action_in_vocabulary": False}
        else:
            # Missing resource_type must not switch the check off.
            allowed = sorted({a for acts in by_type.values() for a in acts})
            if rec["action"] not in allowed:
                return VerifyResult(False, "labels", f"action {rec['action']!r} is not a known action; expected one of {allowed}")

    expected = compute_diff(declared_state, observed_state)
    if not expected:
        return VerifyResult(False, "no_drift", "declared_state and observed_state are identical")
    # The diff is computed exactly in code, so the model's drift_diff is not a gate:
    # on real plans it was wrong on the first turn in 5/10 items and "repairs" only
    # copied the diff the verifier handed back. Record the match; the agent replaces
    # the model's diff with this one.
    model_diff_matched = normalize_diff(report["drift_diff"]) == normalize_diff(expected)

    target = rec["target_path"]
    if not any(path_covers(target, e["path"]) for e in expected):
        return VerifyResult(
            False,
            "target_path",
            f"target_path {target!r} does not cover any drifted path. The drifted paths are: "
            f"{[e['path'] for e in expected]}",
            {"expected_diff": expected, "model_diff_matched": model_diff_matched, **action_note},
        )

    details: dict = {"expected_diff": expected, "model_diff_matched": model_diff_matched, **action_note}
    if policy_dir is not None:
        try:
            observed_denies = opa_deny(policy_dir, {"resource_type": resource_type, "state": observed_state}, STATE_QUERY)
            post = apply_reconciliation(declared_state, observed_state, target)
            post_denies = opa_deny(policy_dir, {"resource_type": resource_type, "state": post}, STATE_QUERY)
        except OpaError as exc:
            return VerifyResult(False, "opa_error", str(exc))
        widened = widen_target(target, expected) if post_denies else None
        if widened is not None:
            # The model fixed one of several elements the drift added together
            # (public-read-write adds a READ and a WRITE grant). If reverting their
            # common parent satisfies policy, use that instead of failing every turn.
            try:
                wpost = apply_reconciliation(declared_state, observed_state, widened)
                wdenies = opa_deny(policy_dir, {"resource_type": resource_type, "state": wpost}, STATE_QUERY)
            except OpaError as exc:
                return VerifyResult(False, "opa_error", str(exc))
            if not wdenies:
                details["widened_target"] = {"from": target, "to": widened}
                target, post, post_denies = widened, wpost, wdenies
        details.update(observed_violations=observed_denies, post_reconciliation_violations=post_denies)
        if post_denies:
            return VerifyResult(
                False,
                "opa_eval",
                "after applying the reconciliation at target_path "
                f"{target!r} the resource still violates policy: {post_denies}",
                details,
            )
        # Severity calibration: lower to "low" only when OPA positively classifies
        # every drifted attribute as a benign transition and nothing is violated live.
        try:
            benign = opa_deny(policy_dir, {"resource_type": resource_type, "declared": declared_state,
                                           "observed": observed_state}, BENIGN_QUERY)
        except OpaError as exc:
            return VerifyResult(False, "opa_error", str(exc))
        benign_attrs = {b["attr"] for b in benign if isinstance(b, dict)}
        drifted_attrs = {str(parse_path(e["path"])[0]) for e in expected if parse_path(e["path"])}
        if (benign_attrs and drifted_attrs <= benign_attrs and not observed_denies
                and risk.get("severity") != "low"):
            details["severity_adjusted"] = {"from": risk["severity"], "to": "low",
                                            "reasons": sorted({b["reason"] for b in benign})}
        # Policy is satisfied; record any drift the chosen target_path left behind
        # (e.g. a secondary field outside target_path) so a reviewer can see it.
        residual = compute_diff(declared_state, post)
        if residual:
            details["residual_drift"] = residual

    return VerifyResult(True, "complete", "report verified", details)


def widen_target(target: str, diff: list[dict]) -> str | None:
    """Parent list path when target is one element and its siblings drifted too.

    "grant[1]" with "grant[2]" also added -> "grant". Only ever one level up, and
    only to a path that still covers nothing but drifted siblings of the target.
    """
    if not target.endswith("]") or "[" not in target:
        return None
    parent = target[: target.rfind("[")]  # also strips a trailing range
    if not parent:
        return None
    siblings = [e["path"] for e in diff
                if path_covers(parent, e["path"]) and not path_covers(target, e["path"])]
    return parent if siblings else None


# --------------------------------------------------------------------------- #
# Layer 2: real Terraform root module
# --------------------------------------------------------------------------- #
def _tf_env() -> dict:
    env = dict(os.environ)
    env.setdefault("TF_IN_AUTOMATION", "1")
    cache = env.setdefault("TF_PLUGIN_CACHE_DIR", str(Path(tempfile.gettempdir()) / "tf-plugin-cache"))
    Path(cache).mkdir(parents=True, exist_ok=True)
    return env


def verify_terraform(tf_dir: Path, policy_dir: Path, run_plan: bool = False) -> VerifyResult:
    tf = tf_bin()
    if shutil.which(tf) is None:
        return VerifyResult(False, "terraform_missing", f"`{tf}` binary not found on PATH")
    env = _tf_env()

    # Without a plan, skip the backend so validate works with no credentials.
    # With a plan, the real backend is needed, otherwise terraform refuses to plan.
    init_cmd = [tf, "init", "-input=false", "-no-color"]
    if not run_plan:
        init_cmd.insert(2, "-backend=false")
    init = _run(init_cmd, tf_dir, env)
    if init.returncode != 0:
        return VerifyResult(False, "terraform_init", (init.stderr or init.stdout).strip())

    val = _run([tf, "validate", "-json", "-no-color"], tf_dir, env)
    try:
        payload = json.loads(val.stdout)
    except json.JSONDecodeError:
        return VerifyResult(False, "terraform_validate", (val.stderr or val.stdout).strip())
    if not payload.get("valid", False):
        diags = [
            f"{d.get('summary', '')}: {d.get('detail', '')}".strip(": ")
            for d in payload.get("diagnostics", [])
            if d.get("severity") == "error"
        ]
        return VerifyResult(False, "terraform_validate", "\n".join(diags) or "invalid configuration")

    if not run_plan:
        return VerifyResult(True, "validate_only", "terraform validate passed")

    # The binary plan and its JSON hold sensitive values in plain text, so neither is ever
    # written to the user's module: the plan lives in a temp dir and the JSON in memory.
    with tempfile.TemporaryDirectory(prefix="drift-") as tmp:
        plan_file = str(Path(tmp) / "verify.tfplan")
        plan = _run([tf, "plan", "-input=false", "-lock=false", "-no-color", f"-out={plan_file}"], tf_dir, env)
        if plan.returncode != 0:
            return VerifyResult(False, "terraform_plan", (plan.stderr or plan.stdout).strip())
        show = _run([tf, "show", "-json", plan_file], tf_dir, env)
    if show.returncode != 0:
        return VerifyResult(False, "terraform_show", (show.stderr or show.stdout).strip())
    try:
        plan_doc = json.loads(show.stdout)
    except json.JSONDecodeError:
        return VerifyResult(
            False,
            "terraform_show",
            "`terraform show -json` did not return JSON. In GitHub Actions set "
            "terraform_wrapper: false on hashicorp/setup-terraform "
            "(tofu_wrapper: false on opentofu/setup-opentofu).",
        )

    try:
        denies = opa_deny(policy_dir, plan_doc, PLAN_QUERY)
    except OpaError as exc:
        return VerifyResult(False, "opa_error", str(exc))
    if denies:
        return VerifyResult(False, "opa_eval", "\n".join(denies), {"violations": denies})
    return VerifyResult(True, "complete", "terraform validate + plan + opa eval passed")
