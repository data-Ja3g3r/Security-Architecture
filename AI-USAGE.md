# AI usage

## Tools and where they were used

| Tool | Used for | Parts |
|---|---|---|
| **Claude (Opus 5.5, in Claude Code)**, working in my repository and a Linux workspace | log analysis (`jq`, DuckDB), drafting Terraform, manifests, workflows and write-ups, running scanners and validators | all parts and setup |
| terraform 1.9.8, gitleaks, yamllint, Trivy, checkov, Bandit, pip-audit | deterministic checks of everything the AI produced | all |

The AI did most of the drafting. My working rule was **"nothing counts until a tool or the data confirms it"**:
- Terraform was validated against the pinned providers.
- WAF rules were replayed against the request log (`part1-cloudflare/replay_rules.py`).
- The detection SQL was run against the CloudTrail export.
- The YAML RCE was exploited before the fix and re-tested after it.
- Every commit is co-authored with the AI in the history, so the reviewer can see how the work progressed.

## Framework enrichment harness

I used a **custom framework-mapping harness** to enrich the findings for compliance and to give a view of key risk indicators. I built it with Claude for this submission. It has two parts:
- `frameworks/mappings.toml`: one entry per finding with MITRE ATT&CK, MITRE ATLAS, NIST CSF 2.0, SOC 2, ISO 27001:2022, OWASP/CWE/SSDF/SLSA IDs and the control applied, plus 10 KRIs with targets and data sources.
- `scripts/render_coverage.py`: generates [`COVERAGE.md`](COVERAGE.md). That file has a findings × frameworks matrix, a framework → findings coverage index, and the KRI table. `scripts/check.sh` fails if `COVERAGE.md` drifts from the mappings.

How it was used:
- The AI proposed the mappings, and I kept only those the evidence supports: ATT&CK techniques come only from events in the logs.
- **ATLAS is applied only where an AI system is in the attack surface** (agent skills and instruction files, Part 3). It is not applied to the Part 2 incident, which had no AI/ML angle.
- The mappings are an aid for audit and prioritisation. They are not evidence by themselves.

The same session produced `scripts/scan_agent_files.py`, a CI check for malicious agent skills, instruction files and hidden content in Markdown. It has a built-in self-test of 12 cases.

## Where the AI was wrong, and how it was caught

1. **A WAF rule that would have blocked real readers (Part 1).** The first idea was to block "forged" browser User-Agents, such as `Chrome/…` without `AppleWebKit`, because the credential-stuffing traffic looked like that. A query over the log showed that **legitimate blog readers have exactly the same shortened UA**: the export simplifies all UAs. I dropped the rule and used the attackers' ASN on the login and voucher paths instead. The gap is noted in `FINDINGS.md`.
2. **An invented version pin (Part 3).** The rotation Terraform first pinned the AWS Serverless Application Repository app to `semantic_version = "1.1.367"`. Nothing backed that number, and the catalogue could not be reached from the workspace. It was removed, and `rotation.tf` now says to pin the version current on the day of the first apply.
3. **A rotation step that was wrong (Part 3).** The first draft of `ROTATION.md` said the second, early rotation "changes `orders_app`'s password" and stopped there. Walking through the alternating-user algorithm showed that `AWSCURRENT` then flips **back** to `orders_app`, which causes a second rolling restart. The step now says so.
4. **Access policy that would have broken the blog (Part 1).** `wp-admin/*.php` in the Access application also matches `admin-ajax.php`, which public pages call. This was found by reading the paths again after `terraform validate` raised a deprecation warning on `self_hosted_domains`. Fix: switch to `destinations`, and add a more specific bypass application for `admin-ajax.php`.
5. **A developer guide that silently dropped keys (Part 3).** The first guide told developers to add a key to the existing ExternalSecret. That ExternalSecret uses a `template`, which only renders the keys listed in it, so the new secret would never have reached the pod. The guide now uses one ExternalSecret per secret.
6. **A scanner that flagged safe configs (setup).** The first version of `scan_agent_files.py` used a regex to find unpinned MCP servers, and it reported a correctly pinned `npx -y pkg@1.4.2` as unpinned. The self-test's negative case caught it, and the check now parses the JSON instead.
7. **Word limits.** `ROLLOUT.md`, `part5-design/DESIGN.md` and `README.md` came out 10-20% over their limits. I counted the words and cut.

## What I would not delegate to AI

- Severity calls and the order of containment steps (Part 2): I checked every one against the CloudTrail fields.
- Any claim of a "fix" without a test that fails before it and passes after it.
- Whether a provided file is inconsistent. The AI surfaced candidates; I accepted only those I could show in the data (for example the `198.18.0.0/15` IOCs, and the Aurora endpoint vs `rds_instance_identifier`).
