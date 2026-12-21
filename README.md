# learnapp security take-home

**Start here:**
1. [`part1-cloudflare/FINDINGS.md`](part1-cloudflare/FINDINGS.md): the blog is already compromised, and the API skips the managed WAF.
2. [`part2-incident/INCIDENT.md`](part2-incident/INCIDENT.md): PII was exfiltrated through a persistence key.
3. [`part3-secrets/ROTATION.md`](part3-secrets/ROTATION.md) and [`part3-secrets/terraform/`](part3-secrets/terraform/).

Every claim points to a file and line, or to the `jq` / SQL query that produced it. [`COVERAGE.md`](COVERAGE.md) maps all findings to ATT&CK, ATLAS, NIST CSF 2.0, SOC 2 and ISO 27001, with KRIs. It is generated from `frameworks/mappings.toml`.

## What I did

| Part | Result | Look at |
|---|---|---|
| 1 Cloudflare | 9 patterns, 4 High. Rules 18 → 12 (+1 temporary), 2 rate limits. Replayed on the 7-day sample: every High/Medium pattern is stopped, 0 legitimate requests blocked (old config: 85 Android downloads and a school). Origins locked to Cloudflare | `FINDINGS.md`, `zone.tf`, `replay_rules.py`, `network/`, `NETWORK.md`, `ROLLOUT.md` |
| 2 Incident | Job vs 3 attacker sources; persistence key, 4 user exports stolen. Access is cut first with an IP-conditioned deny (the job keeps running); keys are deleted last. Detection tested: 22/22 attacker events, 0/18 job events | `INCIDENT.md`, `detection.sql` |
| 3 Secrets | Secrets Manager, per-service KMS, namespaced ESO store, IRSA and OIDC pinned to exact subjects. **Alternating-user rotation**, because the app never re-reads its password. AppProject, workflow, AI-draft review (7 blockers) | `terraform/`, `k8s/`, `ROTATION.md`, `AI-REVIEW.md`, `FINDINGS.md` |
| 4 Scan | 5 scanners, 18 rows (6 false positives, 4 issues no tool saw). YAML RCE proven by exploit, then fixed with a fail-then-pass test; CI → AWS-admin path fixed | `SCAN.md`, `fixes.diff` |
| 5 Design | Diagram, top 5 risks from Parts 1-4, 6-month plan with evidence and owners | `part5-design/DESIGN.md` |

## Checks

`scripts/check.sh` runs the same steps as `.github/workflows/checks.yml`:
- `terraform fmt -check`
- `init` and `validate` for every module (Cloudflare `~> 4.52`, AWS `~> 5.0`)
- `yamllint --strict`
- `gitleaks` over the full history
- an agent-file/Markdown supply-chain scan (`scripts/scan_agent_files.py`)
- a check that `COVERAGE.md` is current

Lock files are not committed: nothing is applied.

## Fictional secrets

No secret value is quoted: key IDs are AWS documentation examples (`…EXAMPLE`) or truncated (`AKIAQ4QU…`), and `fixes.diff` holds none. The secret scan therefore runs **without any allowlist**; `.gitleaksignore` is empty on purpose.

## Not committed (assignment rule 5)

The two log files, `leaked-commit.diff`, `platform-gitops/`, `ai-draft/` and the bundle are not committed. `.gitignore` keeps them out if the package is unpacked into the repo. To re-run `replay_rules.py`, pass it the package's `http-requests.jsonl`.

## What I cut, and why

- **Docker image scan (Part 4):** Docker was not available. I reviewed the Dockerfile and flagged the EOL base image instead.
- **Semgrep:** its rules registry was unreachable, so Bandit covers SAST.
- **Part 1:** no Terraform for the ALB listener itself. The AWS Load Balancer Controller owns it, so mTLS is set by an Ingress annotation, documented in `alb-mtls.tf`.
- **Part 3:** no Kyverno policies or kustomize overlays. They are described in `PLAN.md` and `ci/README.md`.
- **Only syntax-checked:** Cloudflare rule expressions and SAR rotation parameters (the APIs evaluate them, `validate` cannot). I would confirm them first in a sandbox.

## Assumptions

Each part's facts are taken as given; inconsistencies are listed in each FINDINGS file. Thresholds and dates are my choices, with the reasoning next to them.
