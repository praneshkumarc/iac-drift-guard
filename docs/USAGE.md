# Usage

## Read-only cloud access

The tool runs `plan -refresh-only -lock=false`: it never applies, writes state or takes the
state lock. For AWS, use a role with the managed `ReadOnlyAccess` policy plus one of these
inline policies, which stop that role from reading your data and secrets:

| Your state | Policy |
|---|---|
| Local, or not in S3 | `iam/drift-readonly-guardrails.json` |
| S3 backend | `iam/drift-readonly-guardrails-s3-backend.json`: replace `STATE_BUCKET`, `STATE_KEY_PREFIX`, `ACCOUNT_ID` and `LOCK_TABLE` |
| S3 backend encrypted with your own KMS key | the S3 one, plus `iam/drift-state-kms-read.json` |

**Logging in from GitHub Actions:** use OIDC, so no AWS keys are stored
([GitHub's guide](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)).
Limit the role's trust policy to your repo and branch. Repos created after July 15, 2026 use a
subject that includes numeric IDs, `repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/main`, so the
`repo:OWNER/REPO:...` form in older guides is rejected. To look yours up:

```bash
gh api repos/OWNER/REPO/actions/oidc/customization/sub
```

The first two have been used against real AWS. The KMS one passes IAM Access Analyzer with no
findings, but hasn't been tested with a real KMS-encrypted state bucket.

## Command line

```bash
export AWS_PROFILE=my-readonly-profile
terraform -chdir=/path/to/infra/prod init
python3 scripts/drift_check.py /path/to/infra/prod --engine rules
```

| Option | Meaning |
|---|---|
| `--engine rules` | Rules and OPA only. Needs just Python and OPA |
| `--engine hybrid` (default) | Also uses the model for resource types the rules don't cover; needs `--server` |
| `--fail-on critical` | Exit 2 when verified drift reaches this severity |
| `--out DIR` | Where to write `drift_report.md` and `.json` (default `./drift_report`) |
| `--plan-json FILE` | Use an existing `show -json` file. Delete it afterwards: it holds secrets in plain text |

**OpenTofu** is used automatically when `terraform` isn't installed. If you have both, set
`DRIFT_TF_BIN=tofu`.

**Exit codes:** `0` no drift, or everything verified · `1` an item failed verification ·
`2` verified drift at or above `--fail-on` · `3` Terraform error.

## Running the model locally

`hybrid` needs the model only for resource types the rules don't cover. With Docker, about
9 GB of disk, and ideally 10 GB or more of free memory (less works, but slower):

```bash
export MODEL_REPO=praneshkumarc/iac-drift-guard-qwen2.5-coder-7b-gguf
export MODEL_FILE=drift-coder-7b-Q8_0.gguf MODEL_REVISION=main
export MODEL_SHA256=3f72be0316e3e78bd518fa824b4c0e4b5b431563e76b41be2fbb11afc86f6797
bash action/scripts/start_llm.sh        # serves http://127.0.0.1:8080/v1

python3 -m pip install -r action/requirements.txt
python3 scripts/drift_check.py /path/to/infra/prod --server http://127.0.0.1:8080/v1
docker rm -f drift-guard-llm
```

In GitHub Actions this happens automatically, on Linux runners with Docker, and only when an
item needs the model. It uses about 10 GB of disk; a standard runner has about 14 GB free, so
free some up first if your job already uses a lot. To use a hosted endpoint instead, set `llm_base_url`; your redacted
drift data is then sent to it.

## Reading the report

| If the live change was… | Do this |
|---|---|
| **Unwanted** | Run `terraform plan`, review it, then `terraform apply`. Your code already declares the right value |
| **Intended** | Change the `.tf` code to match, until `terraform plan` shows no changes |

- **Drift outside target_path** lists changes the main recommendation doesn't cover.
- **`action_in_vocabulary: false`** (JSON) means the resource type is outside the known set,
  so the action name is free-form.
- **Policies** live in `policies/`. Point `policy_dir` at your own copy to change them.
