"""Map a model-proposed action onto the canonical action vocabulary, in code.

On held-out real plans the model named the right fix in its own words
(`restrict_ingress`, `remove_acl_entry`, `restore_owner_tag`) and needed a
whole extra generation turn to pick the dataset's label. This does that mapping
deterministically instead.

How it works: actions differ by WHAT they act on, not by the verb ("restore",
"reenable", "revert" are interchangeable here). So both the proposal (plus its
target_path) and each allowed action are reduced to object CONCEPTS via a
synonym table. The proposal maps to the single allowed action sharing the most
concepts with the proposal's own words (target_path only breaks ties). No
match or a tie -> no mapping, and the verifier asks the model
again as before. It never invents an action: output is always an allowed one.

Resource types outside the label space (e.g. aws_kms_key) have no vocabulary to
map onto; the verifier accepts a well-formed action for those as-is and marks
it out-of-vocabulary rather than forcing it into an unrelated label.
"""
from __future__ import annotations

import re

# token -> concept. Verbs are deliberately absent: they don't discriminate.
_CONCEPTS: dict[str, tuple[str, ...]] = {
    # Direction only. Ports/protocols (ssh, rdp, port) say nothing about ingress vs
    # egress: "restrict_ports" on an egress rule was mis-mapped to remove_ingress_rule
    # in held-out batch 3 while they were listed here.
    "ingress": ("ingress", "inbound"),
    "egress": ("egress", "outbound"),
    "encryption": ("encryption", "encrypt", "encrypted", "sse", "kms", "cmk", "aes256"),
    "versioning": ("versioning", "version", "versions", "versioned"),
    "acl": ("acl", "acls", "grant", "grants", "grantee", "entry", "entries"),
    "exposure": ("public", "private", "world", "anonymous", "allusers", "exposure", "exposed", "open"),
    "access": ("access", "accessible", "publicly"),
    "backup": ("backup", "backups", "snapshot", "snapshots", "pitr"),
    "retention": ("retention", "expiry", "expiration", "ttl", "days"),
    "tag": ("tag", "tags", "label", "labels", "owner", "costcenter", "managedby"),
    "size": ("instance_type", "type", "size", "resize", "class", "downsize", "upsize"),
    "privilege": ("privilege", "privileges", "least", "wildcard", "escalation", "permission",
                  "permissions", "privileged", "root", "statement"),
    "scanning": ("scan", "scanning", "scans", "vulnerability"),
    "flow_logs": ("flow", "flowlog", "flowlogs"),
    "auth": ("auth", "iam", "authorization", "authentication", "authn", "authz"),
    "limits": ("limit", "limits", "quota", "quotas", "cpu", "memory"),
}
_TOKEN_TO_CONCEPT = {tok: concept for concept, toks in _CONCEPTS.items() for tok in toks}

ACTION_FORMAT = re.compile(r"^[a-z][a-z0-9]*(_[a-z0-9]+){0,6}$")


def concepts(*texts: str) -> set[str]:
    found = set()
    for text in texts:
        low = (text or "").lower()
        if "instance_type" in low:
            found.add("size")
        for tok in re.split(r"[^a-z0-9]+", low):
            if tok in _TOKEN_TO_CONCEPT:
                found.add(_TOKEN_TO_CONCEPT[tok])
    return found


def normalize_action(proposed: str, target_path: str, allowed: list[str]) -> str | None:
    """Return the allowed action the proposal means, or None if not confident."""
    if proposed in allowed:
        return proposed
    if not allowed:
        return None
    # The proposal's own words must name the object; target_path only breaks ties.
    # Otherwise any nonsense action ("delete_everything") would map via the path.
    own, path = concepts(proposed), concepts(target_path)
    if not own:
        return None
    scored = sorted(((len(own & concepts(a)), len(path & concepts(a)), a) for a in allowed), reverse=True)
    best = scored[0]
    runner_up = scored[1] if len(scored) > 1 else (0, 0, "")
    if best[0] == 0 or best[:2] == runner_up[:2]:
        return None
    # Veto: if the target_path points at a different allowed action's object than
    # the one the words matched, the evidence conflicts -> refuse, don't guess.
    if path and not (path & concepts(best[2])) and any(path & concepts(a) for a in allowed if a != best[2]):
        return None
    return best[2]
