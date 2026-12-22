"""Check a Terraform root module for drift and triage it with the fine-tuned model.

    # on your Mac, model runs in-process (no server needed)
    python scripts/drift_check.py /path/to/terraform/root

    # against a running mlx_lm.server / vLLM endpoint instead
    python scripts/drift_check.py /path/to/root --server http://127.0.0.1:8080/v1

    # from a plan you already have (terraform show -json of a -refresh-only plan)
    python scripts/drift_check.py --plan-json drift_plan.json

What it does, in order:
  1. terraform plan -refresh-only -lock=false -out=<temp>   (READ-ONLY: never applies,
     never takes the state lock; uses whatever cloud credentials your shell has)
  2. terraform show -json <temp plan> -> capture_drift.py: redact secrets, align
     lists, drop S3 mirrors, keep deletions; the temp plan files are then deleted
  3. for each drifted resource: model proposes -> verifier + OPA check -> repair
  4. writes drift_report.json + drift_report.md to --out and prints the markdown

Exit codes: 0 no drift or all verified, 1 something failed verification,
2 verified drift at/above --fail-on severity, 3 terraform error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "action"))

from agent import ENGINES, load_items, openai_chat, render_markdown, triage_item  # noqa: E402
from capture_drift import drift_items, refresh_only_plan  # noqa: E402
from drift_core import SEVERITY_RANK, load_label_space  # noqa: E402
from rules import load_table  # noqa: E402

DEFAULT_MODEL = "mlx-community/Qwen2.5-Coder-7B-Instruct-4bit"


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def mlx_chat(model_id: str, adapter: str | None, max_tokens: int = 768):
    if adapter and not Path(adapter).exists():
        raise RuntimeError("this resource type needs the model, and none is set up: pass --server <url> "
                           "(see docs/USAGE.md), or use --engine rules")
    from mlx_lm import generate, load
    from mlx_lm.sample_utils import make_sampler

    log(f"      loading {model_id}" + (f" + adapter {adapter}" if adapter else "") + " ...")
    model, tok = load(model_id, adapter_path=adapter)
    sampler = make_sampler(temp=0.0)

    def chat(messages: list[dict]) -> str:
        prompt = tok.apply_chat_template(messages, add_generation_prompt=True, tokenize=False)
        return generate(model, tok, prompt=prompt, max_tokens=max_tokens, sampler=sampler, verbose=False)

    return chat


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tf_dir", nargs="?", help="Terraform root module (already `terraform init`-ed)")
    ap.add_argument("--plan-json", help="use this `terraform show -json` output instead of running terraform")
    ap.add_argument("--model", default=DEFAULT_MODEL, help="base model, or a fused model directory")
    ap.add_argument("--adapter", default=str(ROOT / "adapters"), help="LoRA adapter dir ('' for none)")
    ap.add_argument("--server", help="OpenAI-compatible endpoint instead of running the model in-process")
    ap.add_argument("--server-model", default="default_model", help="model name sent to --server")
    ap.add_argument("--policy-dir", default=str(ROOT / "policies"))
    ap.add_argument("--max-turns", type=int, default=3)
    ap.add_argument("--engine", default="hybrid", choices=ENGINES,
                    help="hybrid: rules for known resource types, model for the rest (default)")
    ap.add_argument("--fail-on", default="none", choices=["none", *SEVERITY_RANK])
    ap.add_argument("--out", default="drift_report", help="directory for drift_report.json/.md")
    args = ap.parse_args()
    if not args.tf_dir and not args.plan_json:
        ap.error("give a Terraform directory or --plan-json")

    if not args.plan_json:
        log(f"[1/4] terraform plan -refresh-only in {args.tf_dir} (read-only)")
    try:
        plan = (json.loads(Path(args.plan_json).read_text()) if args.plan_json
                else refresh_only_plan(Path(args.tf_dir).resolve()))
    except (RuntimeError, OSError, json.JSONDecodeError) as exc:
        log(f"error: {exc}")
        return 3

    log("[2/4] capturing drift (secrets redacted)")
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    items_file = out_dir / "drift_input.json"
    items_file.write_text(json.dumps(drift_items(plan), indent=2))
    items = load_items(items_file)
    if not items:
        log("No drift: live infrastructure matches Terraform state.")
        (out_dir / "drift_report.json").write_text(json.dumps({"terraform": None, "items": []}, indent=2))
        return 0
    log(f"      {len(items)} drifted resource(s): " + ", ".join(i["address"] for i in items))

    log("[3/4] triage + verification")
    _chat = []

    def model_chat():  # loaded on first use: in hybrid mode most runs never need it
        if not _chat:
            log("      loading the model for resource types the rules don't cover")
            _chat.append(openai_chat(args.server, "local-dev", args.server_model) if args.server
                         else mlx_chat(args.model, args.adapter or None))
        return _chat[0]

    label_space = load_label_space()
    table = load_table()
    results = []
    for it in items:
        res = triage_item(it, args.engine, table, model_chat, Path(args.policy_dir), label_space, args.max_turns)
        res["address"], res["resource_type"] = it["address"], it["resource_type"]
        sev = ((res.get("report") or {}).get("risk") or {}).get("severity", "?")
        log(f"      {it['address']}: {res['engine']} verified={res['verified']} turns={res['attempts']} severity={sev}")
        results.append(res)

    log(f"[4/4] writing {out_dir}/drift_report.json and .md")
    (out_dir / "drift_report.json").write_text(json.dumps({"terraform": None, "items": results}, indent=2))
    md = render_markdown(results, None)
    (out_dir / "drift_report.md").write_text(md)
    print(md)

    if not all(r["verified"] for r in results):
        return 1
    worst = max((SEVERITY_RANK.get(((r.get("report") or {}).get("risk") or {}).get("severity"), -1)
                 for r in results), default=-1)
    if args.fail_on != "none" and worst >= SEVERITY_RANK[args.fail_on]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
