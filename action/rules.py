"""Deterministic drift triage: lookups learned from the training split, no model.

Used by agent.py's hybrid router for resource types the training data covers.

  template   per resource type, vote by which top-level attributes changed
             (aws_instance: instance_type -> revert_instance_type, tags -> restore_tag)
  labels     action, severity, category and the most common cause of that template
  target     the template's target pattern with list indices wildcarded
             (statement[N], egress[N], encryption, scan_on_push ...), matched against the
             computed diff paths and their parents; otherwise the diff's common prefix
  split map  provider split resources (aws_s3_bucket_acl ...) mapped to their template by hand
  unseen     a resource type outside the table gets restore_<attribute> and the live OPA
             verdict; the hybrid router sends those to the model instead

The learned table ships as rules_table.json.
`rules_chat()` returns a ChatFn, so reconcile_item verifies, widens targets and calibrates
severity exactly as it does for the model.
"""
from __future__ import annotations

import collections
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from drift_core import compute_diff  # noqa: E402
from verifier import RESOURCE_TYPE_ALIASES, STATE_QUERY, opa_deny  # noqa: E402

TABLE_PATH = Path(__file__).resolve().parent / "rules_table.json"

# Optional hand map ("rules + split map" variant): provider split resources whose attribute
# names never appear in the training data. Not learned; written from the provider docs.
SPLIT_ACTIONS = {
    "aws_s3_bucket_acl": "set_acl_private",
    "aws_s3_bucket_versioning": "reenable_versioning",
    "aws_s3_bucket_server_side_encryption_configuration": "reenable_encryption",
    "aws_vpc_security_group_ingress_rule": "remove_ingress_rule",
    "aws_vpc_security_group_egress_rule": "restrict_egress",
}

# Optional "rules + keywords" variant for resource types never seen in training: severity and
# category from attribute names and world-open values, first match wins. Written before the
# unseen-type test batch was run; generic, not per scenario. Not used by the router.
KEYWORD_RULES = [
    (("public", "principal", "assume_role", "trust", "acl", "grant"), "critical", "security"),
    (("encrypt", "kms", "sse", "password", "auth", "policy", "tls", "ssl"), "high", "security"),
    (("backup", "point_in_time", "recovery", "deletion_protection", "multi_az", "replica"), "high", "availability"),
    (("retention", "logging", "log_"), "medium", "compliance"),
    (("size", "instance_class", "capacity", "throughput", "shard", "memory", "storage"), "medium", "cost"),
    (("enabled", "state", "alarm", "action", "schedule", "health"), "medium", "availability"),
]
WORLD_OPEN = re.compile(r'"(AWS|Principal)":\s*"\*"|0\.0\.0\.0/0|::/0')


def keyword_risk(diff: list[dict], observed: Any) -> tuple[str, str]:
    if WORLD_OPEN.search(json.dumps(observed)):
        return "critical", "security"
    paths = " ".join(d["path"].lower() for d in diff)
    for words, severity, category in KEYWORD_RULES:
        if any(w in paths for w in words):
            return severity, category
    return "medium", "compliance"


_SEG = re.compile(r"\.?([^.\[\]]+)|(\[\d+(?::\d+)?\])")


def prefixes(path: str) -> list[str]:
    """'a.b[0].c' -> ['a', 'a.b', 'a.b[0]', 'a.b[0].c']"""
    out, cur = [], ""
    for name, idx in _SEG.findall(path):
        cur = cur + idx if idx else (f"{cur}.{name}" if cur else name)
        out.append(cur)
    return out


def norm(path: str) -> str:
    return re.sub(r"\[\d+(?::\d+)?\]", "[N]", path)


def top_attrs(diff: list[dict]) -> list[str]:
    seen = []
    for d in diff:
        top = prefixes(d["path"])[0] if d["path"] else ""
        if top and top not in seen:
            seen.append(top)
    return seen


def common_prefix(paths: list[str]) -> str:
    if not paths:
        return ""
    lists = [prefixes(p) for p in paths]
    best = ""
    for i in range(min(len(x) for x in lists)):
        if len({x[i] for x in lists}) == 1:
            best = lists[0][i]
        else:
            break
    return best or paths[0]


def learn(train_path: Path) -> dict:
    templates: dict[str, dict] = {}
    votes: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    per_type: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for line in open(train_path, encoding="utf-8"):
        row = json.loads(line)
        user = json.loads(row["messages"][1]["content"])
        gold = json.loads(row["messages"][2]["content"])
        rt = user["resource_type"]
        rec, risk = gold["reconciliation"], gold["risk"]
        key = (rt, rec["action"])
        t = templates.setdefault(json.dumps(key), {
            "resource_type": rt, "action": rec["action"], "severity": risk["severity"],
            "category": risk["category"], "causes": collections.Counter(), "targets": collections.Counter(),
        })
        t["causes"][gold["drift_cause"]] += 1
        t["targets"][norm(rec["target_path"])] += 1
        per_type[rt][json.dumps(key)] += 1
        for top in top_attrs(compute_diff(user["declared_state"], user["observed_state"])):
            votes[f"{rt}|{top}"][json.dumps(key)] += 1
    for t in templates.values():
        t["cause"] = t.pop("causes").most_common(1)[0][0]
        t["target"] = t.pop("targets").most_common(1)[0][0]
    return {"templates": templates, "votes": {k: dict(v) for k, v in votes.items()},
            "per_type": {k: dict(v) for k, v in per_type.items()}}


def pick_target(pattern: str, diff: list[dict]) -> str:
    paths = [d["path"] for d in diff]
    for p in paths:
        for cand in prefixes(p):
            if norm(cand) == pattern:
                return cand
    return common_prefix(paths)


def triage(item: dict, table: dict, policy_dir: Path | None, split_map: bool = False,
           keywords: bool = False) -> dict:
    rt = item["resource_type"]
    diff = compute_diff(item["declared_state"], item["observed_state"])
    lookup = RESOURCE_TYPE_ALIASES.get(rt, rt)
    if lookup in table["per_type"]:
        score: collections.Counter = collections.Counter()
        for top in top_attrs(diff):
            score.update(table["votes"].get(f"{lookup}|{top}", {}))
        key = (score or collections.Counter(table["per_type"][lookup])).most_common(1)[0][0]
        hint = SPLIT_ACTIONS.get(rt) if split_map else None
        if split_map and rt == "aws_security_group_rule":
            hint = {"ingress": "remove_ingress_rule", "egress": "restrict_egress"}.get(
                (item["observed_state"] or {}).get("type") or (item["declared_state"] or {}).get("type"))
        if hint and json.dumps([lookup, hint]) in table["templates"]:
            key = json.dumps([lookup, hint])
        t = table["templates"][key]
        action, severity, category, cause = t["action"], t["severity"], t["category"], t["cause"]
        target = pick_target(t["target"], diff)
        live = []
        if policy_dir is not None:
            live = opa_deny(policy_dir, {"resource_type": rt, "state": item["observed_state"]}, STATE_QUERY)
        changed = ", ".join(top_attrs(diff)) or "state"
        reason = "; ".join(live) or f"{changed} changed outside Terraform"
        patch = f"# restore {target} to the declared value"
    else:
        tops = top_attrs(diff) or ["state"]
        live = []
        if policy_dir is not None:
            live = opa_deny(policy_dir, {"resource_type": rt, "state": item["observed_state"]}, STATE_QUERY)
        action = "restore_" + re.sub(r"[^a-z0-9]+", "_", tops[0].lower()).strip("_")
        severity, category = ("high", "security") if live else ("medium", "compliance")
        if keywords:
            severity, category = keyword_risk(diff, item["observed_state"])
        cause = "manual_change_via_console"
        target = common_prefix([d["path"] for d in diff]) if len(tops) == 1 else tops[0]
        reason = "; ".join(live) or f"{tops[0]} differs from the declared state"
        patch = f"# restore {target} to the declared value"
    return {"drift_cause": cause, "drift_diff": diff,
            "reconciliation": {"action": action, "target_path": target, "hcl_patch": patch, "reason": reason},
            "risk": {"severity": severity, "category": category}}


def rules_chat(table: dict, policy_dir: Path | None, split_map: bool = False, keywords: bool = False):
    """A ChatFn for reconcile_item: answers from the first user message, ignores feedback."""
    def chat(messages: list[dict]) -> str:
        item = json.loads(messages[1]["content"])
        return json.dumps(triage(item, table, policy_dir, split_map, keywords))
    return chat


def load_table(path: Path = TABLE_PATH) -> dict | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def known_type(resource_type: str, table: dict | None) -> bool:
    """True when the learned table covers this type (directly or as a split-resource alias)."""
    return bool(table) and RESOURCE_TYPE_ALIASES.get(resource_type, resource_type) in table["per_type"]
