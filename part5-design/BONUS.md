# Part 5 bonus: AI-era controls, automation and leadership view

**This file is optional reading, beyond the assignment's scope.** `DESIGN.md` is the answer and stays within 900 words. Everything below comes **after** the 6-month plan, unless it is marked as running today.

Ownership tags are the same as in DESIGN.md: *me*, *with platform*, or *hand-off*.

## 1. Skills and Markdown checks on every PR (two layers)

| Layer | What | Status |
|---|---|---|
| 1. Deterministic | `scripts/scan_agent_files.py` finds hidden Unicode, override phrases, `curl \| sh`, credential paths, exfiltration hosts, hidden comments and unpinned MCP servers in skills, agent instruction files and Markdown | **Running today** in this repo's CI, with a 12-case self-test |
| 2. Semantic | An LLM reviewer runs only on PRs that touch agent paths (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, rules, MCP configs, prompts). It classifies the *intent* of the change: exfiltration, privilege or scope expansion, disabling checks, obfuscated or conditional instructions ("when running in CI…"), or a tool call the skill's stated purpose does not need | Planned (*me*). It starts as an **advisory** PR comment and becomes **blocking** after 4 weeks of tuning on our own PR history |

**Guardrails for layer 2:**
- The reviewer runs in a job **with no secrets and no write token**, the same as an untrusted PR (Part 3).
- It treats the diff as data and returns a fixed JSON verdict (`category`, `evidence_line`, `confidence`).
- A human from CODEOWNERS makes the final call.
- **Cost stays small:** it only runs on the narrow path list, which is a few PRs a week.

## 2. Registries: skills, models and agents

- **Skill registry** (*with platform*):
  - One internal repository of approved skills and MCP servers. Each entry has an owner, a version pin and a review record.
  - Agents are configured through managed settings to load skills only from the registry.
  - Third-party skills are reviewed like dependencies (layer 1 and 2 checks, plus licence).
- **Allowed AI models** (*me*, approval *hand-off* to Legal/DPO), a short list keyed to data class:
  - **Public and internal data:** approved hosted providers with a DPA, no training on our data, and EU processing where available.
  - **Customer PII and secrets:** only self-hosted or air-gapped models in our VPC, or none.
  - **Enforcement:** an egress allow-list of AI API hosts (proxy/Cloudflare Gateway) and SSO-only access to AI tools.
- **Agent registry** (*me*):
  - Every agent (IDE agents, CI agents, bots) has its **own identity**: a GitHub App or workload role, never a person's token. Each entry records scopes, owner and expected behaviour.
  - **Unknown agents** are caught by alerts on new GitHub Apps or OAuth grants, new AI-provider API keys, and egress to AI hosts not on the list.
  - **Misbehaving agents** are caught by baselines per agent identity: pushes to protected branches, secret reads, action volume, new repositories touched. This uses the same alerting path as `detection.sql` in Part 2.

## 3. Model scanning, AIBOM, and semantic IaC evals (future planning)

- **Model scanning** (after month 6, when we first load third-party models):
  - Scan artefacts before they reach the infrastructure, because pickle-based formats execute code on load. Prefer `safetensors`.
  - Run ModelScan or picklescan in CI, verify hashes against the source, and store approved models in a private registry (MITRE ATLAS AML.T0010).
- **AIBOM:** a CycloneDX ML-BOM next to each SBOM, listing models, versions, datasets, prompts/skills and providers. It answers "where do we use model X" during an incident, and it is evidence for ISO 42001 and EU AI Act questions.
- **Semantic evals for IaC, not only scanners.** Parts 3 and 4 show why:
  - the AI draft *validated* and still let any pod read every secret;
  - no scanner saw the fork-PR → `Action:*` path.

  So we evaluate the **`terraform plan` JSON** against invariants, using OPA/conftest:
  - trust policies need an exact `sub`;
  - no `0.0.0.0/0` reaches a data tier;
  - KMS decryption goes only through the intended service.

  On top of that, an LLM summary of the plan's *effect* ("this widens who can assume role X"). A weekly drift run compares live state with the invariants, to catch slow erosion that no single PR shows.

## 4. Exposure and vulnerability management at AI speed

Exploits now follow disclosure within days, so the loop must be automated:
1. **Continuous external exposure discovery:** Cloudflare DNS, certificate-transparency logs and cloud public IPs, diffed daily. B1–B7 in Part 1 would have shown up here.
2. **Prioritise by real risk:** CISA KEV, EPSS and reachability, not raw CVSS.
3. **Automatic fix PRs:** Renovate.
4. **SLAs:** KEV items within 48 h, Critical within 7 days.

All of it feeds the KRIs in `COVERAGE.md`.

## 5. Where the cost-effective option wins

| Need | Cheap choice now | Upgrade trigger |
|---|---|---|
| Detection | GuardDuty + Security Hub + targeted queries (Part 2) | more than 3 noisy sources, or a SOC hire |
| Staff access to internal apps | Cloudflare Zero Trust free tier (50 users) | over 50 users |
| Scanners | open source (gitleaks, Trivy, checkov, OPA) | a review burden that a vendor's triage would remove |
| Semantic PR/IaC review | LLM calls on narrow paths only | coverage of all PRs once false positives are low |
| Dashboards | the compliance platform already paid for + one Grafana on the log archive | board-level reporting needs |

## 6. Compliance and incident dashboard for leadership (*me*, month 3)

One page, refreshed daily, in plain language:
- **Compliance:** SOC 2 and ISO control status from the compliance platform (pass/fail/overdue), and evidence gaps before the observation period.
- **Risk:** the KRI table (active user keys, secrets past rotation, origins open, overdue vulnerabilities, unknown agents), each with a trend.
- **Incidents:** open incidents by severity and age, next deadline (for example the GDPR 72 h clock in Part 2), and owner.
- **One sentence per red item:** what it means for the business, and who is fixing it.

**Cost:** close to zero. It reuses the compliance platform's dashboard plus one Grafana board on data we already collect.
