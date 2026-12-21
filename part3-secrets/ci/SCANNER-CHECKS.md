# Scanner checks in the CI/CD path (plan for orders-api and the ~25 services)

**What this file is:** the checks we plan to run, in order, from the developer's laptop to the cluster. It goes with `ci/README.md` and `ci/deploy.yml`.
- **Running today** in this repository's own CI: `gitleaks`, `terraform validate`, `yamllint` and the agent/Markdown scanner.
- **Planned rollout** for service repos: everything else in the table.

Thresholds follow Part 4: **block only on findings that are fixable and matter. Anything else is reported, not blocked.**

| Stage | Check | Tool | Blocks when | Framework anchor |
|---|---|---|---|---|
| Laptop | Secrets in staged changes | gitleaks pre-commit hook | any finding | SSDF PS.1, CWE-798 |
| Push | Secrets matching provider patterns | GitHub push protection | any finding (bypass needs a reason and is alerted) | SOC 2 CC6.1 |
| PR | Secrets in the full history | `gitleaks git` | any finding | ISO 8.24 |
| PR | **Workflow security**: `pull_request_target`, unpinned actions, `permissions:` missing or write-all, script injection from `${{ github.event.* }}`, OIDC without `environment` | zizmor + actionlint | any high | SLSA Build L2, SSDF PO.3, ATT&CK T1195.002 |
| PR | **Agent instruction files and Markdown**: hidden Unicode, prompt-injection phrases, pipe-to-shell, credential paths, exfil hosts, HTML comments in agent files, unpinned MCP servers | `scripts/scan_agent_files.py` (in this repo, with `--self-test`) | any high | ATLAS AML.T0051, AML.T0010 |
| PR | Manifests: schema, no `Secret` kind, images by digest from our ECR, non-root, no hostPath | kubeconform + Kyverno CLI (`kyverno apply` with the cluster policies) | any violation | NIST CSF PR.PS-01, SOC 2 CC8.1 |
| PR | IaC: public S3, `0.0.0.0/0` ingress, IAM `*`, **trust policies without an exact `sub`**, KMS key policies without `kms:ViaService` | checkov (short allow-list of checks) + OPA/conftest for the trust-policy rules | any listed check | ISO 8.9, CSF PR.AA-05 |
| PR | Dependencies | Trivy fs / pip-audit / `npm audit` (by stack) | fixable HIGH/CRITICAL in runtime dependencies | OWASP A06, ISO 8.8 |
| PR | SAST | Semgrep (pinned ruleset) or Bandit | HIGH severity and HIGH confidence, new findings only | SSDF PW.7, OWASP A03 |
| Build | Image vulnerabilities and secrets in layers | Trivy image | fixable HIGH/CRITICAL; any secret | CSF PR.PS-02 |
| Build | Provenance and SBOM | GitHub build provenance attestation + Syft SBOM | missing attestation (enforced at admission later) | SLSA Build L2/L3 |
| Admission | Only signed images from our ECR; no plain Secrets | Kyverno `verifyImages` + policies | always | SOC 2 CC8.1 |
| Nightly | Everything above, all severities; ECR re-scan; expired suppressions | same tools, scheduled | never blocks; opens tickets | ISO 8.8, KRI "suppressions expired" |

## Why agent files and Markdown are in scope

- **Agent files are executable instructions:** skills (`SKILL.md`), `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, Copilot instructions and `.mcp.json` tell coding agents what to run, with the developer's credentials and token.
- **The attacks are invisible in review:**
  - a PR that adds `curl … | sh` to a skill
  - hidden Unicode-tag text that a reviewer cannot see but a model reads
  - an MCP server pulled unpinned by `npx -y`

  Each looks like a docs change and runs like code. That is a supply-chain attack on the developer, not on production (MITRE ATLAS AML.T0051 indirect prompt injection, AML.T0010 AI supply chain compromise).
- **Controls:**
  - the scanner above
  - **CODEOWNERS (security) on every agent path**
  - a policy that agents run without production credentials, so a hijacked agent hits the same wall as an untrusted PR (`deploy.yml`: PRs get no AWS access)
- **Suppressions:** `.agentscanignore` (path, rule, reason, expiry), reviewed by CODEOWNERS like `.gitleaksignore`.
