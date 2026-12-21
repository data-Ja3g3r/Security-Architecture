# Part 3, task 1: findings in the current setup

Evidence points to the sample files in `platform-gitops/` (not committed) and to `CONTEXT.md`.

**Bottom line:**
- A live payment key sits in Git.
- Every pull request runs with a never-rotated AWS key that can read *every* secret in the account.
- Anyone who can merge to `main` deploys to production with no project boundary.

**Framework mapping:** findings are mapped to NIST CSF 2.0, NIST SP 800-53, SOC 2, ISO 27001, SSDF and SLSA in [`COVERAGE.md`](../COVERAGE.md). The CI/CD scanner plan, including checks for malicious agent skills and Markdown, is in [`ci/SCANNER-CHECKS.md`](ci/SCANNER-CHECKS.md).

## Critical

| # | Finding | Evidence | Why it matters |
|---|---|---|---|
| C1 | **Live PSP key committed to Git** in plain text ("temporary, for the hotfix") | `apps/payments/values.yaml:9` `PSP_LIVE_KEY: psp_live_…` | Anyone with read access to the repo (since 2023: every engineer, every fork, every CI log that prints values) can take payments or refunds. It must be revoked at the PSP and rotated. Deleting the line does not remove it from history |
| C2 | **Pull-request code runs with the production deploy key** | `.github/workflows/deploy.yml:5` `pull_request:` together with `:15-16` `secrets.GHA_DEPLOY_KEY_*` and `:21` `./scripts/bump-and-push.sh` from the PR's own checkout | Any branch pushed to the repo (not forks; GitHub withholds secrets from forks) runs arbitrary code with the deploy key before review, and can print it |
| C3 | **The deploy key can read and change every secret in the account** | `iam/gha-deploy-policy.json:5` `"secretsmanager:*"` on `"*"`; `:4` `"ecr:*"` on `"*"` | Combined with C2 and C4, one leaked or misused key gives every production secret, plus the power to delete images or rewrite repository policies (`ecr:*`) |
| C4 | **Long-lived IAM user key, never rotated since 2023-02** | `deploy.yml:14` comment; CONTEXT.md "GitHub Actions deploys with a long-lived IAM user" | It never expires. Its exposure surface is every workflow run since 2023. Part 2 shows how such a key gets used within minutes of a leak |

## High

| # | Finding | Evidence | Why it matters |
|---|---|---|---|
| H1 | **Secret values travel by direct chat and land in a note every engineer can open** | `docs/secrets-runbook.md:6` (sent in a DM), `:13` ("prod secrets" note, "All engineers can open that note") | Every production secret is readable by every engineer and sits in chat history. There is no record of who read what, and no way to scope access per service |
| H2 | **Secrets are created by hand with a cluster-admin kubeconfig from a laptop** | `docs/secrets-runbook.md:7-10` | Cluster-admin credentials live on laptops. Changes bypass Git and review, so the cluster drifts from the repository and nobody can rebuild it. `--from-literal` also puts the value in shell history |
| H3 | **No rotation, ever** | `docs/secrets-runbook.md:16` ("No request has been made so far"); CONTEXT.md "no rotation schedule" | Every password shared since launch is still valid, including those held by people who have left |
| H4 | **All apps run in the Argo CD `default` project with auto-sync, prune and self-heal from `main`** | `argocd/application-orders-api.yaml:7` `project: default`, `:10` `targetRevision: main`, `:16` `automated: {prune: true, selfHeal: true}` | `default` allows any source repo, any namespace, any cluster and cluster-scoped resources. A merge to `apps/orders-api/` can deploy a ClusterRoleBinding, and auto-prune deletes whatever a bad commit removes. There is no promotion gate between staging and prod |

## Medium

| # | Finding | Evidence | Why it matters |
|---|---|---|---|
| M1 | **Pods run as the namespace's `default` service account** | `apps/orders-api/deployment.yaml:14` | Every workload in the namespace shares one identity. You cannot give orders-api (and only orders-api) an AWS role or RBAC |
| M2 | **Password read once from an env var, and pods do not restart when the Secret changes** | `deployment.yaml:23-27`; CONTEXT.md | Rotation is impossible without a manual restart, and a careless rotation is an outage (see ROTATION.md). Env vars also show up in crash dumps and `/proc/<pid>/environ` |
| M3 | **`DB_USER` is a literal in the manifest** | `deployment.yaml:21-22` | It blocks alternating-user rotation (ROTATION.md prerequisites) |
| M4 | **Actions pinned to mutable tags, no `permissions:` block, no environment protection** | `deploy.yml:11,12,19`; no `permissions:` key | A compromised action tag runs with the deploy key, and `GITHUB_TOKEN` gets the repository's default (possibly write) scope |
| M5 | **Image referenced by mutable tag** | `deployment.yaml:17` `orders-api:2.41.0` | Whoever can push that tag (C3: `ecr:*`) changes what production runs without a Git change. Use digests plus ECR tag immutability |

## Low

| # | Finding | Evidence | Why it matters |
|---|---|---|---|
| L1 | **The CI user has EKS read access it should not need** | `gha-deploy-policy.json:6` | With GitOps, CI never talks to the cluster. The extra permission is an attack-path enumeration aid |
| L2 | **No securityContext, resources or probes** | `deployment.yaml:15-31` | Root by default, no limits, and no readiness gate to stop a bad rollout |
| L3 | **2-day turnaround** | `docs/secrets-runbook.md:15`; CONTEXT.md | This is how secrets end up in `values.yaml` (C1). A slow secure path creates insecure shortcuts |

## Inconsistencies I noticed

- CONTEXT says the database is RDS `orders-db`, but the host is `orders-db.cluster-xyz…`, an Aurora **cluster** endpoint. The starter `variables.tf` calls it `rds_instance_identifier`. The rotation design works for both, but the Lambda must use the cluster (writer) endpoint.
- The CI user can read EKS and calls `bump-and-push.sh`. That suggests CI used to deploy directly, but Argo CD now syncs from Git. I assumed GitOps is the intended model and removed cluster access from CI.
- `deployment.yaml` reads `orders-api-secrets`, while the AI draft writes `orders-db`. There is no migration step between them (AI-REVIEW.md).
