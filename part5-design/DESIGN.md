# Part 5: security design for learnapp

**In one line:** in 6 months, every way in (staff, code, traffic) passes one identity layer and one reviewed path, logged where the auditor can read it.

Framework mapping and KRIs: [`COVERAGE.md`](../COVERAGE.md). Optional AI-era bonus: [`BONUS.md`](BONUS.md).

## 1. Target

```mermaid
flowchart TB
  subgraph STAFF[Staff identity - boundary: Google Workspace]
    GW[Google Workspace SSO<br/>MFA: passkeys / security keys for admins]
    BG[Break-glass: 2 AWS root-level users<br/>hardware keys in a safe, alert on use]
  end

  subgraph DELIVERY[Delivery path - boundary: protected main + production environment]
    GH[GitHub: SSO, branch protection,<br/>CODEOWNERS, secret push protection]
    CI[GitHub Actions: PRs no creds;<br/>main -> OIDC role per repo]
    REG[ECR: immutable tags, scan on push]
    ARGO[Argo CD: one AppProject per team,<br/>SSO RBAC, sync windows]
  end

  subgraph EDGE[Edge - boundary: Cloudflare zone]
    CF[Cloudflare WAF + rate limits]
    ACC[Cloudflare Access for staff apps]
  end

  subgraph AWS[AWS Organization - boundary: per-env accounts + SCPs]
    ALB[ALB: CF IPs + mTLS only]
    EKS[EKS: IRSA per service,<br/>Kyverno policies, no public API]
    SM[Secrets Manager + KMS per service<br/>rotation]
    DATA[(RDS / S3: KMS, private,<br/>Block Public Access org-wide)]
  end

  subgraph DETECT[Logging and detection - boundary: separate log-archive account]
    LOGS[(Log archive S3, Object Lock:<br/>CloudTrail org trail, Cloudflare logs,<br/>EKS audit, Workspace audit)]
    GD[GuardDuty + Security Hub]
    ALERT[Alerts -> on-call rota<br/>not a mailbox]
  end

  subgraph EVID[Audit evidence]
    CAP[Compliance platform: pulls AWS, GitHub,<br/>Google, Cloudflare configs + tickets]
  end

  GW --> GH & ACC & ARGO
  GW -- IAM Identity Center --> AWS
  GH --> CI -- push by digest --> REG
  ARGO -- pull Git --> EKS
  REG --> EKS
  Users((Customers)) --> CF --> ALB --> EKS
  ACC --> EKS
  EKS --> SM & DATA
  AWS & CF & GH & GW --> LOGS --> GD --> ALERT
  AWS & GH & GW & CF --> CAP
```

## 2. Top 5 risks today

| # | Risk | Seen in | Control |
|---|---|---|---|
| 1 | **Long-lived credentials and misplaced secrets** | P2 (key abused 7 min after push, PII exported), P3 C1/C4, P4 key in history, P1 F-1 | IAM Identity Center for people, OIDC/IRSA for machines, SCP denying `iam:CreateAccessKey`; Secrets Manager + rotation (Part 3); gitleaks + GitHub push protection |
| 2 | **Origins and staff tools reachable around the WAF**; compromised blog | P1 B1-B7, F-1 | Origin lockdown, Access + tunnels (Part 1); blog to its own account or SaaS |
| 3 | **CI/CD can be steered by untrusted code** | P3 C2, P4 (`pull_request_target` + `Action:*` role) | PRs get no credentials; OIDC with exact `sub` per repo and environment; AppProjects; digests |
| 4 | **Account takeover** of customers and staff | P1 F-3 (4 takeovers), admin-tool without MFA | Phishing-resistant MFA via SSO for all staff tools; breached-password check and per-account throttling in the API |
| 5 | **Attacks are not noticed** | P2 (alert to an unread mailbox, 45 h), P1 webshell ran all week | Org CloudTrail + GuardDuty to an on-call rota; Cloudflare security events alerting; a simple detection backlog |

## 3. Plan

**Who does it:** *me* = I build it; *with platform* = I build it, a platform engineer reviews; *hand-off* = someone else builds it, for the reason given.

### Months 0-2: stop active exposure, start the evidence clock

| Item | Evidence for the auditor | Who |
|---|---|---|
| Part 2 and Part 1 F-1 incidents closed; IR runbook + on-call alert routing | Incident tickets with timeline; alert-routing config | me |
| IAM Identity Center with Google Workspace, MFA enforced; IAM users inventoried, keys disabled; SCPs (no access keys, no leaving the org, region allow-list) | IdP config export; credential report showing 0 active user keys; SCP JSON in Git | with platform |
| Org CloudTrail + GuardDuty + Security Hub into a log-archive account with Object Lock | Trail config; GuardDuty findings with ticket links | me |
| GitHub org: SSO, branch protection, push protection, gitleaks/Trivy gates (Part 4 CI gate) | Org settings exported by the compliance platform; PR check history | me |
| Cloudflare changes from Part 1 | Terraform PRs; before/after replay results | me |
| Compliance platform connected to AWS, GitHub, Google, Cloudflare, HR | Continuous control tests | me |

### Months 2-4: standard paths

| Item | Evidence | Who |
|---|---|---|
| Secrets Manager + ESO rollout to all 25 services (Part 3 plan) | Secret inventory with owner and rotation date; rotation logs | with platform |
| Argo CD AppProjects per team, SSO RBAC, CI OIDC roles per repo | Project manifests in Git; Argo CD audit log | with platform |
| Origin lockdown + Access for admin-tool and WordPress (Part 1 network) | SG/ALB config; Access logs | with platform |
| Access reviews (quarterly) and joiner/leaver flow from the HR system | Signed review records in the compliance platform | **hand-off: People/IT**, because they own HR data and the process |
| Policies (access, change, incident, vendor, data classification) | Approved policy documents with acknowledgements | me (write), **hand-off: CEO/CTO approval** |

### Months 4-6: prove it works

| Item | Evidence | Who |
|---|---|---|
| Kyverno policies in Enforce (no plain Secrets, digests only, non-root) | Policy reports | with platform |
| Restore test of RDS backups; tabletop incident exercise | Test record, exercise report | with platform |
| External penetration test of API + mobile | Report + remediation tickets | **hand-off: vendor** (independence is what the auditor wants) |
| Security awareness training + phishing test | Completion records from the compliance platform | **hand-off: People/IT** |
| ISO 27001 risk register and Statement of Applicability, reusing the SOC 2 controls | Risk register, SoA | me |

**Deliberately later:**
- A SIEM: GuardDuty, Security Hub and targeted alerts suffice at this size; an untuned SIEM is the unread mailbox again.
- Vault and dynamic credentials (Part 3, task 2).
- Bot Management (Enterprise only).
- EKS runtime agents, until the basics give clean signals.

**Budget (estimates, about $40k a year):**

| Item | Estimate |
|---|---|
| GuardDuty + Security Hub | ~$12k |
| Penetration test | ~$15k |
| Cloudflare Zero Trust | free up to 50 users; ~$4k beyond |
| Scanners | open source |

## 4. My first 30 days, hands-on

1. Contain Part 2: keys disabled, job on an instance role, GDPR assessment to the DPO.
2. Contain Part 1 F-1: rebuild the blog, ship the WAF rules.
3. Revoke the PSP key, take `pull_request` out of the deploy workflow, and ship the GitHub OIDC roles.
4. Org CloudTrail + GuardDuty, with alerts to the on-call rota.
5. Identity Center with Workspace SSO; disable IAM user keys.
6. GitHub push protection plus the CI gate from Part 4.
7. Connect the compliance platform.

## 5. Developer friction

1. **The CI gate (secrets and vulnerabilities).**
   - *How it slows developers:* PRs fail.
   - *How I make it cheap:*
     - Only fixable HIGH and CRITICAL issues block.
     - A false positive is one line in `.gitleaksignore` or `.trivyignore`, with a reason and an expiry date, reviewed by CODEOWNERS (security).
     - The same checks run as a pre-commit hook.
     - I review the false-positive rate monthly and tune the rules.
2. **No standing production access (SSO, Access, break-glass).**
   - *How it slows developers:* people lose `kubectl` and console shortcuts.
   - *How I make it cheap:*
     - Read-only prod access is granted to every engineer by default, with one SSO login a day.
     - Write access is self-service and time-boxed (1 h, logged, with an approver from the team, not from security).
     - Deploys and rollbacks go through Argo CD buttons the team already owns.
     - If people still ask for admin, the paved road is missing something: my backlog, not their workaround.
