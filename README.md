# IaC Drift Guard

Finds out-of-band changes to your Terraform or OpenTofu infrastructure, and tells you what
changed, how serious it is and what to restore. It only reads: it never applies, writes
state or takes a lock, and by default your drift data never leaves your CI runner.

![Demo: triaging three drifted resources](docs/demo/demo.gif)

> **Beta.** Severity is a suggestion: keep your existing checks, and read
> [how it was tested](#how-it-was-tested) first.

## Try it in a minute (no cloud account, no model)

Needs Python 3.10+ and [OPA](https://www.openpolicyagent.org/docs/#running-opa).

```bash
git clone https://github.com/praneshkumarc/iac-drift-guard && cd iac-drift-guard
python3 scripts/drift_check.py --plan-json examples/refresh_only_plan.json
```

## Use it in GitHub Actions

```yaml
name: Drift
on:
  schedule: [{cron: "17 6 * * 1-5"}]
  workflow_dispatch:
permissions: {contents: read}
jobs:
  drift:
    runs-on: ubuntu-latest
    permissions: {contents: read, id-token: write}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: aws-actions/configure-aws-credentials@789683517d297d8e6dae7a179e3ab5483a61a739 # v6.3.3
        with:
          role-to-assume: arn:aws:iam::<account>:role/drift-readonly   # read-only, see iam/
          aws-region: us-east-1
      - uses: praneshkumarc/iac-drift-guard@v0.1.0
        with:
          tf_dir: infra/prod
          engine: rules            # hybrid also triages less common resource types, with a model
          fail_on_severity: critical
          # tf_tool: opentofu
          # tf_version: 1.17.3     # match the version that wrote your state
          # tf_init_args: -backend-config=prod.s3.tfbackend
```

The report appears in the job summary, and is written to `drift_report.md` and `.json`.

| `engine` | Who answers | Cost per run |
|---|---|---|
| `rules` | Learned rules plus OPA. Covers 11 common resource types; other types get a generic answer whose severity you should not rely on | seconds |
| `hybrid` (default) | Rules for those types, a fine-tuned 7B model for the rest, on your runner's CPU | seconds if every type is known; otherwise about 5 min to start the model plus 2 to 3 min per unknown resource on a 2-vCPU runner |

**Known types:** security groups, S3 buckets, RDS and EC2 instances, IAM policies, log groups,
flow logs, Lambda function URLs, ECR repositories, Kubernetes deployments and pods.

**On your own machine:** `scripts/drift_check.py /path/to/root`; see [docs/USAGE.md](docs/USAGE.md).

## How it works

```
refresh-only plan ─► redact secrets ─► drift items ─► rules, or the model for unknown types
                                                          │  report JSON
                                                          ▼
                       verify: schema · label space · recomputed diff ·
                       target coverage · OPA on the reconciled state
                                                          │ fail → rules: model · model: ≤3 turns
                                                          ▼
                       drift_report.json / .md · job summary · severity gate
```

A report counts as *verified* only if those deterministic checks pass. "Verified" means it's
consistent with the actual diff and your policies, not that the severity is certain to match
your own judgment.

## How it was tested

The author ran every test below. They're small, and some of them were also used to fix bugs.

| test | result |
|---|---|
| 60 drifts captured from real Terraform plans (5 LocalStack batches, 2 rounds on real AWS), expected answers written beforehand | 57 fully right, 60 passed verification |
| 11 drifts on 10 resource types the model never saw in training (LocalStack) | severity and category right on all 11; 10 fully right |
| This Action from GitHub, on real AWS with OIDC login and S3 state: 3 drifts, 2 answered by rules and 1 by the model | all 3 fully right; state file unchanged |
| Resources nobody changed | none reported in the final version's runs |

What that doesn't tell you:
- **RDS, ECR and Kubernetes** were tested only on synthetic data, never on a real plan.
- **Real AWS** covered security groups, S3, IAM policies, log groups, flow logs, EC2, Lambda
  URLs, VPCs, subnets, KMS keys and SQS. Azure and Google Cloud are untested.
- **Several changes to one resource at once** are the weakest case: the severity of the less
  serious change may be reported.

## Secrets

Plan JSON contains sensitive values in plain text. The tool keeps plan files in a temporary
folder that it deletes, and redacts values that Terraform marks as sensitive, plus anything
whose name looks like a secret, before triage or reports. A secret in an attribute that is
neither marked sensitive nor named like one would **not** be redacted.

## License

Apache-2.0. The model used by `hybrid` is fine-tuned from Qwen2.5-Coder-7B-Instruct
(Apache-2.0) on `Snaseem2026/iac-drift-pairs` (Apache-2.0). Terraform and OpenTofu are not
included. This project is not affiliated with HashiCorp, OpenTofu or AWS.
