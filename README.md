# learnapp security take-home

[![checks](https://github.com/data-Ja3g3r/Security-Architecture/actions/workflows/checks.yml/badge.svg)](https://github.com/data-Ja3g3r/Security-Architecture/actions/workflows/checks.yml)
Terraform valid · YAML lint · gitleaks over full history · agent-file scan · framework map current

> **Gist:** two active compromises were found in the provided data: the blog has a webshell, and the leaked key was used to steal PII. Both are contained without customer downtime. Every fix is validated, replayed or exploit-tested, not just written. Beyond that value add designs were suggested and economic and cost effective parts were also discussed to make sure leadership stays informed

## At a glance

| Part | Headline finding | What I built | Proof |
|---|---|---|---|
| **1 Edge** | Blog webshell; API **skips the managed WAF** (SQLi reached the DB); 4 account takeovers; our rules blocked Android users | 18 → **12 WAF rules**, voucher rate limit, origins locked to Cloudflare (SG + own-cert mTLS, tunnels, Access) | [replay](part1-cloudflare/FINDINGS.md#verification): all High/Med stopped, **0 legit blocked** |
| **2 Incident** | Key abused **7 min** after push; **persistence key** created; 4 PII exports stolen | Access cut first (job keeps running), keys deleted last; ATT&CK-mapped timeline | [detection.sql](part2-incident/detection.sql): **22/22 attacker, 0/18 job** events |
| **3 Secrets** | Live PSP key in Git; PRs run with a key that reads **every** secret | Secrets Manager + per-service KMS + ESO, exact-`sub` IRSA/OIDC, **alternating-user rotation**, AppProject, AI-draft review (7 blockers) | `terraform validate`; [ROTATION](part3-secrets/ROTATION.md) checks before the old password dies |
| **4 Scan** | YAML **RCE**; fork PR → AWS admin (**no scanner saw it**); key in history | 2 fixes on a branch, triage of 18 rows, CI gate | Exploit ran before the fix; tests **fail → pass** |
| **5 Design** | 5 risks traced to Parts 1-4 | 6-month SOC 2/ISO plan with evidence + owners; [bonus](part5-design/BONUS.md) on AI-era controls | [COVERAGE.md](COVERAGE.md): ATT&CK, ATLAS, NIST CSF 2.0, SOC 2, ISO 27001, KRIs |

**Read first:**
1. [part1 FINDINGS](part1-cloudflare/FINDINGS.md)
2. [part2 INCIDENT](part2-incident/INCIDENT.md)
3. [part3 ROTATION](part3-secrets/ROTATION.md)

## Repository map

```
part1-cloudflare/  FINDINGS, zone.tf, replay_rules.py, network/ (SG, mTLS, Access, tunnels), NETWORK, ROLLOUT
part2-incident/    INCIDENT (timeline, ATT&CK, containment, manager note), detection.sql
part3-secrets/     FINDINGS, DESIGN, terraform/, k8s/, ROTATION, PLAN, DEV-GUIDE, argocd/, ci/, AI-REVIEW
part4-vulnscan/    SCAN (commands, triage, release note, CI gate), fixes.diff
part5-design/      DESIGN (≤900 words), BONUS (optional)
COVERAGE.md        generated from frameworks/mappings.toml
scripts/           check.sh (= CI), scan_agent_files.py, render_coverage.py
```

## Checks

`scripts/check.sh` runs exactly what `.github/workflows/checks.yml` runs:
- `terraform fmt` + `validate` on 3 modules (Cloudflare `~> 4.52`, AWS `~> 5.0`)
- `yamllint --strict`
- `gitleaks` over the full history
- an agent/Markdown supply-chain scan
- a check that `COVERAGE.md` is current

**Fictional secrets:** none are quoted. Key IDs are AWS `…EXAMPLE` values or truncated, so gitleaks runs **with no allowlist**.

**Not committed (rule 5):** the logs, `leaked-commit.diff`, `platform-gitops/`, `ai-draft/` and the bundle. Pass the package's log to `replay_rules.py` to re-run it.

## What I cut, and why

- **Docker image scan:** Docker was not loading on my system unfortunately today due to something I did recently (apologies); the Dockerfile was reviewed instead and I can do this bit once I get time to troubleshoot and redo this if needed.
- **Semgrep:** its registry was unreachable, so Bandit covers SAST.
- **ALB listener:** it is owned by the Load Balancer Controller, so mTLS is set by Ingress annotation (see `alb-mtls.tf`).
- **Kyverno and overlays:** described, not written.
- **Only syntax-checked:** Cloudflare expressions and the rotation-Lambda parameters. I would confirm these first in a sandbox with basic access.

Assumptions and package inconsistencies are listed in each FINDINGS file. How AI was used, and where it was wrong: [AI-USAGE.md](AI-USAGE.md).

## In one picture

![Summary card](docs/summary.png)
