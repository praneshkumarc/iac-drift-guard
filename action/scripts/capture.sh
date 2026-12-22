#!/usr/bin/env bash
# Capture drift for the GitHub Action: optional `terraform init`, then a read-only
# refresh plan turned into redacted drift items by capture_drift.py.
#
# env: TF_DIR (required), TF_INIT (true|false), TF_INIT_ARGS (extra init args),
#      DRIFT_TF_BIN (terraform or tofu, default terraform)
#      RUNNER_TEMP / GITHUB_OUTPUT (set by Actions; defaults allow a local run)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out_dir="${RUNNER_TEMP:-$(mktemp -d)}"
out="$out_dir/drift_input.json"

if [[ -z "${TF_DIR:-}" ]]; then
  echo "::error::IaC Drift Guard needs either drift_json or tf_dir"
  exit 1
fi

if [[ "${TF_INIT:-true}" == "true" ]]; then
  # Word-split the user's extra args on whitespace only (no globbing).
  read -r -a init_args <<< "${TF_INIT_ARGS:-}"
  "${DRIFT_TF_BIN:-terraform}" -chdir="$TF_DIR" init -input=false -no-color ${init_args[@]+"${init_args[@]}"}
fi

"${PYTHON:-python3}" "$here/../capture_drift.py" --tf-dir "$TF_DIR" "$out"
echo "drift_json=$out" >> "${GITHUB_OUTPUT:-/dev/null}"
