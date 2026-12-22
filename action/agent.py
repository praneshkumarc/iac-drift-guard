"""Drift triage agent: rules or model propose, deterministic verifiers decide.

For each drift item (resource_type, declared_state, observed_state, optional
declared_hcl) a drift report is proposed and verify_report() checks it; for the
model, the verifier's message is fed back for up to max_turns attempts. Only
verified reports are marked verified in drift_report.json / .md.

Engines (INPUT_ENGINE, default hybrid: rules are as accurate as the model on the types
they cover and run in milliseconds; the model generalizes to types they don't):
  hybrid  resource types the training data covers go to the learned rules
          (rules.py, one turn); if their report fails verification, or the type is
          unknown, the item goes to the model. Deleted resources use a fixed rule.
  rules   rules only, never calls the model
  model   model for everything (the original behaviour)
`agent.py --plan` runs only the routing (rules + OPA, no model) and reports how many
items need the model (output needs_model), so the Action can skip starting it.

Environment (all optional except where noted):
  INPUT_DRIFT_JSON     (required) file with one drift item or a list of them
  INPUT_TF_DIR         Terraform root module; enables verify_terraform()
  INPUT_POLICY_DIR     Rego policies (default: policies/ next to this action)
  INPUT_RUN_PLAN       "true" to run terraform plan + OPA (needs cloud creds)
  INPUT_MAX_TURNS      verifier repair turns per item (default 3)
  INPUT_FAIL_ON_SEVERITY  none|low|medium|high|critical (default none)
  INPUT_REPORT_DIR     where to write drift_report.{json,md} (default .)
  INPUT_ENGINE         hybrid|rules|model (default hybrid)
  LLM_BASE_URL, LLM_API_KEY, LLM_MODEL
    LLM_MODEL defaults to "default_model": mlx_lm.server only applies
    --adapter-path to requests for "default_model". Sending the base repo id
    silently loads the base model WITHOUT your LoRA adapter.

Secrets: nothing from .tf files is sent to the model. Every item's states are
redacted by attribute name (redact.py) and declared_hcl is always re-rendered
from the redacted declared_state, ignoring any declared_hcl in the input file.
Run capture_drift.py first so Terraform's own sensitive markers are applied too.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))

from drift_core import (  # noqa: E402
    SEVERITY_RANK, build_messages, compute_diff, extract_json, load_label_space, salvage_report,
)
from redact import redact_state, render_hcl  # noqa: E402
from rules import known_type, load_table, rules_chat  # noqa: E402
from verifier import STATE_QUERY, OpaError, VerifyResult, opa_deny, verify_report, verify_terraform  # noqa: E402

ChatFn = Callable[[list[dict]], str]
DEFAULT_POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"


def reconcile_item(
    item: dict,
    chat: ChatFn,
    *,
    policy_dir: Path | None,
    label_space: dict | None,
    max_turns: int = 3,
) -> dict:
    """Run the propose -> verify -> repair loop for one drift item."""
    if not item.get("resource_type"):
        # Without it the per-type action check and every OPA policy silently pass.
        msg = "drift item has no resource_type (e.g. aws_security_group); refusing to verify it"
        return {"verified": False, "attempts": 0, "report": None,
                "computed_drift_diff": compute_diff(item["declared_state"], item["observed_state"]),
                "history": [{"attempt": 0, "stage": "input", "ok": False, "message": msg}]}
    if item.get("deleted"):
        return deleted_resource_report(item)
    messages = build_messages(item)
    history: list[dict] = []
    for attempt in range(1, max_turns + 1):
        raw = chat(messages)
        try:
            report = extract_json(raw)
        except json.JSONDecodeError as exc:
            report = salvage_report(raw)  # broken drift_diff: keep the fields that matter
            if report is None:
                result = VerifyResult(False, "json_parse", f"reply is not a JSON object ({exc})")
        if report is not None:
            result = verify_report(
                report,
                resource_type=item.get("resource_type", ""),
                declared_state=item["declared_state"],
                observed_state=item["observed_state"],
                label_space=label_space,
                policy_dir=policy_dir,
            )
        history.append({"attempt": attempt, "stage": result.stage, "ok": result.ok, "message": result.message})
        if result.ok:
            # The diff is ground truth computed in code; the model's copy is only scored.
            report["drift_diff"] = result.details["expected_diff"]
            if "proposed_action" in result.details:  # mapped onto the vocabulary in code
                report["reconciliation"]["proposed_action"] = result.details["proposed_action"]
                report["reconciliation"]["action"] = result.details["action"]
            if "widened_target" in result.details:  # model fixed one of several added siblings
                report["reconciliation"]["proposed_target_path"] = result.details["widened_target"]["from"]
                report["reconciliation"]["target_path"] = result.details["widened_target"]["to"]
            if "severity_adjusted" in result.details:  # OPA: every change is a known-benign transition
                adj = result.details["severity_adjusted"]
                report["risk"]["severity"] = adj["to"]
                report["risk"]["model_severity"] = adj["from"]
                report["risk"]["adjusted_because"] = adj["reasons"]
            if result.details.get("action_in_vocabulary") is False:
                report["reconciliation"]["action_in_vocabulary"] = False
            return {
                "verified": True,
                "attempts": attempt,
                "report": report,
                "model_diff_matched": result.details.get("model_diff_matched", True),
                "observed_violations": result.details.get("observed_violations", []),
                "residual_drift": result.details.get("residual_drift", []),
                "history": history,
            }
        messages = messages + [
            {"role": "assistant", "content": raw},
            {
                "role": "user",
                "content": (
                    f"Verifier rejected attempt {attempt} at stage '{result.stage}': {result.message}\n"
                    "Return the corrected JSON object only."
                ),
            },
        ]
    # Report what policy says about the live state even when the model failed:
    # an unverified item must not look policy-clean.
    live = result.details.get("observed_violations")
    if live is None and policy_dir is not None:
        try:
            live = opa_deny(policy_dir, {"resource_type": item["resource_type"],
                                         "state": item["observed_state"]}, STATE_QUERY)
        except OpaError:
            live = []
    return {
        "verified": False,
        "attempts": max_turns,
        "report": report,
        "computed_drift_diff": compute_diff(item["declared_state"], item["observed_state"]),
        "observed_violations": live or [],
        "history": history,
    }


def deleted_resource_report(item: dict) -> dict:
    """A resource deleted outside Terraform: reported by rule, never by the model.

    The model was trained on changed attributes, not on missing resources, and
    there is nothing for it to infer: the fix is to re-create the resource.
    Deleting a security control (flow logs, bucket encryption, CloudTrail, ...)
    is high severity; anything else is an availability issue.
    """
    control = bool(item.get("security_control"))
    report = {
        "drift_cause": "unknown",
        "drift_diff": compute_diff(item["declared_state"], {}),
        "risk": {"category": "security" if control else "availability",
                 "severity": "high" if control else "medium"},
        "reconciliation": {
            "action": item.get("suggested_action", "recreate_resource"),
            "target_path": "",
            "reason": f"{item['resource_type']} was deleted outside Terraform",
            "hcl_patch": "# unchanged: terraform apply re-creates the declared resource",
        },
    }
    return {"verified": True, "attempts": 0, "source": "rule", "report": report,
            "observed_violations": [], "residual_drift": [],
            "history": [{"attempt": 0, "stage": "rule", "ok": True, "message": "deleted resource; rule-based report"}]}


def openai_chat(base_url: str, api_key: str, model: str, max_tokens: int = 1024) -> ChatFn:
    from openai import OpenAI

    client = OpenAI(base_url=base_url, api_key=api_key)

    def chat(messages: list[dict]) -> str:
        resp = client.chat.completions.create(
            model=model, messages=messages, temperature=0.0, max_tokens=max_tokens
        )
        return resp.choices[0].message.content or ""

    return chat


ENGINES = ("hybrid", "rules", "model")


def _no_model(messages: list[dict]) -> str:
    raise RuntimeError("the model is not needed for this item")


def route(item: dict, engine: str, table: dict | None, policy_dir: Path | None,
          label_space: dict | None) -> tuple[str, dict | None]:
    """Decide who answers this item, without calling the model.

    Returns (engine, finished result or None). A finished result means rules (or a fixed
    rule) produced the final answer; None means the model has to answer.
    """
    if item.get("deleted") or not item.get("resource_type"):
        # Deleted resources get a fixed rule-based report; a missing type is refused.
        # reconcile_item handles both without calling chat.
        return "rules", reconcile_item(item, _no_model, policy_dir=policy_dir, label_space=label_space)
    if engine == "model" or table is None:
        return "model", None
    if engine == "rules" or known_type(item["resource_type"], table):
        res = reconcile_item(item, rules_chat(table, policy_dir, split_map=True), policy_dir=policy_dir,
                             label_space=label_space, max_turns=1)
        if res["verified"] or engine == "rules":
            return "rules", res
        return "model", {"rules_rejected": res["history"][-1]}
    return "model", None


def _without_cause(res: dict) -> dict:
    """Drop drift_cause from what users see: why someone made a change can't be read from the
    diff, and the guess was right only about half the time. The verifier's schema still has it."""
    if res.get("report"):
        res["report"].pop("drift_cause", None)
    return res


def triage_item(item: dict, engine: str, table: dict | None, model_chat: Callable[[], ChatFn],
                policy_dir: Path | None, label_space: dict | None, max_turns: int) -> dict:
    who, res = route(item, engine, table, policy_dir, label_space)
    if who == "rules":
        res["engine"] = "rules"
        return _without_cause(res)
    fallback = (res or {}).get("rules_rejected")
    try:
        res = reconcile_item(item, model_chat(), policy_dir=policy_dir, label_space=label_space, max_turns=max_turns)
    except Exception as exc:  # model endpoint down or misconfigured: report it, keep going
        res = {"verified": False, "attempts": 0, "report": None, "observed_violations": [], "residual_drift": [],
               "history": [{"attempt": 0, "stage": "model_unavailable", "ok": False,
                            "message": f"{type(exc).__name__}: {exc}"}]}
    res["engine"] = "model"
    if fallback:
        res["rules_rejected"] = fallback
    return _without_cause(res)


def render_markdown(results: list[dict], tf_result: VerifyResult | None) -> str:
    lines = ["## IaC Drift Guard report", ""]
    if tf_result is not None:
        icon = "✅" if tf_result.ok else "❌"
        lines += [f"**Terraform check:** {icon} `{tf_result.stage}`: {tf_result.message[:500]}", ""]
    lines += ["| Resource | Verified | Severity | Category | Action | Target | Engine |",
              "|---|---|---|---|---|---|---|"]
    for r in results:
        rep = r.get("report") or {}
        risk = rep.get("risk") or {}
        rec = rep.get("reconciliation") or {}
        lines.append(
            f"| `{r['address']}` | {'✅' if r['verified'] else '❌'} ({r['attempts']} turn(s)) | "
            f"{risk.get('severity', '?')} | {risk.get('category', '?')} | `{rec.get('action', '?')}` | "
            f"`{rec.get('target_path', '?')}` | {r.get('engine', '?')} |"
        )
    for r in results:
        rec = (r.get("report") or {}).get("reconciliation") or {}
        lines += ["", f"### `{r['address']}`"]
        if rec.get("reason"):
            lines.append(f"- **Why:** {rec['reason']}")
        if r.get("observed_violations"):
            lines.append(f"- **Policy violations in live state:** {', '.join(r['observed_violations'])}")
        if rec.get("hcl_patch"):
            lines.append(f"- **Declared value to restore:** `{rec['hcl_patch']}`")
        if r.get("residual_drift"):
            lines.append(f"- **Drift outside target_path:** {json.dumps(r['residual_drift'])}")
        if not r["verified"]:
            lines.append(f"- **Rejected:** {r['history'][-1]['stage']}: {r['history'][-1]['message'][:300]}")
    lines += [
        "",
        "_Declared state is authoritative: the fix is to re-apply the unchanged Terraform "
        "(`terraform apply`) after review, or to update the code if the live change was intended._",
    ]
    return "\n".join(lines) + "\n"


def load_items(drift_json: Path) -> list[dict]:
    data = json.loads(drift_json.read_text(encoding="utf-8"))
    items = data if isinstance(data, list) else [data]
    for i, it in enumerate(items):
        it.setdefault("resource_type", "")
        it.setdefault("address", it.get("resource_name") or f"item[{i}]")
        it["declared_state"] = redact_state(it["declared_state"])
        it["observed_state"] = redact_state(it["observed_state"])
        name = it.get("resource_name") or it["address"].rsplit(".", 1)[-1] or "this"
        it["declared_hcl"] = render_hcl(it["resource_type"] or "unknown", name, it["declared_state"])
    return items


def main() -> int:
    env = os.environ.get
    drift_json = Path(env("INPUT_DRIFT_JSON", "drift_input.json"))
    tf_dir = Path(env("INPUT_TF_DIR")) if env("INPUT_TF_DIR") else None
    policy_dir = Path(env("INPUT_POLICY_DIR") or DEFAULT_POLICY_DIR)
    run_plan = (env("INPUT_RUN_PLAN") or "false").lower() == "true"
    max_turns = int(env("INPUT_MAX_TURNS") or "3")
    fail_on = (env("INPUT_FAIL_ON_SEVERITY") or "none").lower()
    report_dir = Path(env("INPUT_REPORT_DIR") or ".")

    engine = (env("INPUT_ENGINE") or "hybrid").lower()
    if engine not in ENGINES:
        print(f"INPUT_ENGINE must be one of {ENGINES}, got {engine!r}", file=sys.stderr)
        return 3
    table = load_table()
    label_space = load_label_space()

    if "--plan" in sys.argv:  # routing only: no model, no Terraform, no report
        items = load_items(drift_json) if drift_json.exists() else []
        need = [it["address"] for it in items if route(it, engine, table, policy_dir, label_space)[0] == "model"]
        print(f"{len(items)} drift item(s); {len(need)} need the model" + (f": {', '.join(need)}" if need else ""))
        if env("GITHUB_OUTPUT"):
            with open(env("GITHUB_OUTPUT"), "a", encoding="utf-8") as f:
                f.write(f"needs_model={len(need)}\n")
        return 0

    _chat: list[ChatFn] = []

    def model_chat() -> ChatFn:  # created on first use: rules-only runs never touch the endpoint
        if not _chat:
            _chat.append(openai_chat(
                base_url=env("LLM_BASE_URL") or "http://127.0.0.1:8080/v1",
                api_key=env("LLM_API_KEY") or "local-dev",
                model=env("LLM_MODEL") or "default_model",
            ))
        return _chat[0]

    tf_result = None
    if tf_dir is not None:
        tf_result = verify_terraform(tf_dir, policy_dir, run_plan=run_plan)
        print(f"[terraform] {tf_result.stage}: ok={tf_result.ok}")

    results = []
    for item in load_items(drift_json):
        t0 = time.monotonic()
        res = triage_item(item, engine, table, model_chat, policy_dir, label_space, max_turns)
        res["address"] = item["address"]
        res["resource_type"] = item["resource_type"]
        res["seconds"] = round(time.monotonic() - t0, 1)
        print(f"[{item['address']}] {res['engine']}: verified={res['verified']} "
              f"after {res['attempts']} turn(s) in {res['seconds']}s")
        results.append(res)

    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / "drift_report.json").write_text(
        json.dumps({"terraform": tf_result.__dict__ if tf_result else None, "items": results}, indent=2),
        encoding="utf-8",
    )
    md = render_markdown(results, tf_result)
    (report_dir / "drift_report.md").write_text(md, encoding="utf-8")
    if env("GITHUB_STEP_SUMMARY"):
        with open(env("GITHUB_STEP_SUMMARY"), "a", encoding="utf-8") as f:
            f.write(md)

    all_verified = all(r["verified"] for r in results) and (tf_result is None or tf_result.ok)
    worst = max(
        (SEVERITY_RANK.get(((r.get("report") or {}).get("risk") or {}).get("severity"), -1)
         for r in results if r["verified"]),
        default=-1,
    )
    if env("GITHUB_OUTPUT"):
        with open(env("GITHUB_OUTPUT"), "a", encoding="utf-8") as f:
            f.write(f"verified={'true' if all_verified else 'false'}\n")
            f.write(f"report_path={report_dir / 'drift_report.json'}\n")

    if not all_verified:
        print("One or more items failed verification.", file=sys.stderr)
        return 1
    if fail_on in SEVERITY_RANK and worst >= SEVERITY_RANK[fail_on]:
        print(f"Verified drift at or above '{fail_on}' severity.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
