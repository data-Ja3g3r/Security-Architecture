# Part 4: quote-service scan, triage and fixes

## Summary

Three issues block the release:
- **Remote code execution** on the unauthenticated YAML import endpoint. I proved it: the payload ran a shell command.
- **A CI workflow that lets any fork PR take over the AWS account.** It combines `pull_request_target` with a checkout of the PR code and an `Action: "*"` role trusted by every `learnapp/*` repo. No scanner flagged this.
- **A real-looking AWS key in git history.** Commit `9452476` added it, and `e4bba21` "removed" it, but it is still in history.

I fixed the first two in code (`fixes.diff`). The key needs action in AWS, not a code change.

CWE, OWASP, ATT&CK and control-framework IDs for each row are in [`COVERAGE.md`](../COVERAGE.md).

## 1. Scan

I ran the scans in a clone outside the submission repo (`git clone quote-service.bundle`), on Linux. Docker is not available here, so I did not build or scan the image. I reviewed the Dockerfile by hand and with Trivy/checkov misconfiguration checks. Semgrep's registry rules could not be downloaded (network blocked), so Bandit is the SAST tool.

| Kind | Tool and version | Command |
|---|---|---|
| Secrets in git history | gitleaks 8.21.2 | `gitleaks git --redact --report-format json --report-path gitleaks.json .` |
| Dependencies (SCA) | pip-audit 2.10.1 | `pip-audit -r requirements.txt -r requirements-dev.txt --no-deps --disable-pip -f json -o pipaudit.json` |
| Dependencies + IaC + secrets (working tree) | Trivy 0.77.0 | `touch .env && trivy fs --scanners vuln,misconfig,secret --format json -o trivy.json .` |
| SAST (Python) | Bandit 1.9.4 | `bandit -r app.py config.py -f json -o bandit.json` |
| IaC (Terraform, Dockerfile, Actions) | checkov 3.4.15 | `checkov -d . --framework terraform,dockerfile,github_actions --compact -o json` |
| Manual review | (me) | read every file and the full `git log -p` |

## 2. Triage

The table has one row per distinct issue. Duplicates across tools are merged, and *none* in the Tool(s) column means no tool reported it.

| # | Finding | Where | Tool(s) | True / false | Severity here | Why |
|---|---|---|---|---|---|---|
| 1 | **RCE via `yaml.load(..., FullLoader)` with PyYAML 5.3.1** (CVE-2020-14343) | `app.py:87`, `requirements.txt:4` | Bandit B506, pip-audit, Trivy (CRITICAL) | **True** | **Critical** | The endpoint is unauthenticated. I sent a `!!python/object/new` payload and it created a file on the host (see Fix 1). Code execution in the container gives the instance-role credentials (IMDSv1, row 9) |
| 2 | **Fork PRs run code with an AWS admin role** | `.github/workflows/ci.yml:3,7,16`; `infra/main.tf:107-110,125-128` | *none* (checkov's GitHub Actions checks passed) | **True** | **Critical** | `pull_request_target` runs with base-repo permissions and `id-token: write`, and checks out `head.sha`, so `pytest` runs the attacker's tests. The role trusts `repo:learnapp/*` (any repo, branch or PR) and allows `Action: "*"` on `"*"` (checkov CKV_AWS_62/63/286-290 saw the policy, but not the path to it) |
| 3 | **AWS key and secret in git history** | commit `9452476` `config.py:2-3`, "removed" in `e4bba21` | gitleaks (aws-access-token, generic-api-key); Trivy missed it (working tree only) | **True** | **Critical** | The ID has the format of a real key (`AKIAQ4QU…`) for the export job. Removing it in a later commit does not remove it from history or from any clone |
| 4 | **SQL injection** in author search | `app.py:79` | Bandit B608 (Medium, *low* confidence) | **True** | **High** | String formatting into SQL, on an unauthenticated GET. Today the SQLite DB holds only public quotes, so the impact is limited. Next quarter the move to Postgres (see `infra/`) makes it serious, and it is a one-line fix |
| 5 | **Secrets baked into the image** | `Dockerfile:6-7` (`COPY . .`, `COPY .env /app/.env`), no `.dockerignore` | *none* | **True** | **High** | Whatever is in the builder's `.env` ships in an image layer. `COPY . .` also copies `.git`, and with it the key from row 3 |
| 6 | **Public read on the export bucket** | `infra/main.tf:32-44` | checkov CKV_AWS_70/CKV2_AWS_6, Trivy AWS-0086-0093 | **True** | **Medium** | `Principal: "*"` `s3:GetObject`. Quote exports are probably public content anyway, but the bucket is named for "exports", and the next thing written there becomes public. There is no Block Public Access |
| 7 | **DB security group: 5432 open to the internet, and attached to the app instance** | `infra/main.tf:53-59,73` | *none* for 5432 ingress (Trivy flagged only the egress) | **True** | **Medium** | Nothing listens on 5432 yet, but this SG is "for next quarter's Postgres" and will expose the DB. It is also the app host's only SG, so port 8080 is not open at all: the infra as written cannot serve the API (an inconsistency) |
| 8 | **No authentication on `/api/quotes/import`, no body limit** | `app.py:84-98` | *none* | **True** | **Medium** | Anyone can write quotes that appear on lesson screens (content injection, defacement) and send unbounded bodies. Fix 1 adds a size cap; auth must come before production |
| 9 | **IMDSv1 enabled; no instance role; root volume unencrypted** | `infra/main.tf:75-82` | checkov CKV_AWS_79, CKV2_AWS_41; Trivy AWS-0028, AWS-0131 | **True** | **Medium** | IMDSv1 turns any SSRF or RCE (row 1) into credential theft |
| 10 | **EOL base image, root user** | `Dockerfile:1` (`python:3.8`, EOL Oct 2024), no `USER` | Trivy DS-0002, checkov CKV_DOCKER_3 | **True** | **Medium** | No more security patches for the interpreter. Root in the container makes row 1 worse. Not image-scanned (no Docker) |
| 11 | paramiko 2.4.0 (CVE-2018-7750, CVE-2018-1000805) | `requirements.txt:5` | pip-audit, Trivy (CRITICAL/HIGH) | True vulnerability, **not exploitable** | **Low** | Both CVEs affect paramiko's SSH *server* mode, and `grep -rn paramiko *.py` finds no import at all. The fix is to remove the unused dependency |
| 12 | requests 2.19.1, pytest 7.4.0 CVEs | `requirements-dev.txt` | pip-audit | True, **dev-only** | **Low** | They are used only in tests and are not in the image (only `requirements.txt` is installed). Bump them with the rest |
| 13 | Werkzeug 3.0.6 `safe_join` CVEs; Flask 3.0.3 `Vary: Cookie` | `requirements.txt:1-2` | pip-audit, Trivy | **False positive here** | Low | The `safe_join` issues are Windows-only device names, and this runs on Linux. The app uses no sessions. Bump anyway |
| 14 | MD5 use | `app.py:50` | Bandit B324 (HIGH) | **False positive** | none | It builds an in-memory cache key and has no security role. Mark it `usedforsecurity=False` |
| 15 | `subprocess` use | `app.py:5,61` | Bandit B404/B603/B607 | **False positive** | none | The argument list is fixed with no user input. (`/api/version` leaks the git SHA, which is fine) |
| 16 | Bind to 0.0.0.0 | `app.py:103` | Bandit B104 | **False positive** | none | Only in the `__main__` dev server, and a container must bind all interfaces |
| 17 | AWS key in a test fixture | `tests/fixtures/fake_credentials.json:2` | gitleaks, Trivy | **False positive** | none | It reads `FIXTURE…TEST`, it is used only for a shape test, and the comment says so. Suppress it by gitleaks fingerprint |
| 18 | Hygiene: no HEALTHCHECK, no S3 versioning, logging, replication, lifecycle, KMS; EBS optimisation, detailed monitoring; SG descriptions | various | checkov, Trivy | True but noise for a release decision | Low | They do not change risk for this service. Track them, but do not block on them |

## 3. Fixes (branch `fix/ci-oidc-and-yaml-rce`, `fixes.diff`)

**Why these two:** both give an outsider code execution with no credentials. Row 1 gives it on the production host, and row 2 gives AWS account admin from a fork PR. Both are fully fixable in this repository, and both are open today. Row 3 is equally critical, but **a code change cannot fix it**: the key must be revoked in AWS. Row 4 is a one-line fix with limited impact while the data is public quotes.

**Fix 1, YAML RCE:**
- Use `yaml.safe_load`.
- Validate the shape (list of `{author: str, text: str}`, at most 1,000 items) and cap the body at 1 MiB.
- Bump PyYAML to 6.0.2.

*Verified:*
- Before the fix, the exploit request created `/tmp/rce_marker`, so code execution is real.
- After the fix it returns 400 and creates no file.
- The new regression tests `test_import_rejects_python_object_tags` and `test_import_rejects_wrong_shape` **fail on `main` and pass on the branch**: `pytest` gives 2 failed then 7 passed.

**Fix 2, CI takeover:**
- `pull_request` instead of `pull_request_target`.
- No `id-token` permission, since tests need no AWS.
- Checkout pinned to a SHA, with no persisted token.
- In `infra/`: the OIDC trust requires `aud = sts.amazonaws.com` and exactly `repo:learnapp/quote-service:environment:production`, and the role can only push to the `quote-service` ECR repository.

*Verified:* `terraform validate` passes, `yamllint` passes, and I read the trust policy line by line. A PR can no longer get an OIDC token, and if it could, its `sub` (`…:pull_request`) does not match.

**What must happen for row 3, in this order:**
1. Deactivate the key in IAM. Check `get-access-key-last-used` first, because the export job may still use it.
2. Search CloudTrail for the key since 9 Nov, from any IP.
3. Move the job to an instance or IRSA role.
4. Delete the key.
5. Only then, optionally, rewrite history (`git filter-repo`) before the repo is shared more widely. Rewriting first would only hide the evidence.

## 4. Release note to the developers

1. **Blocks the release, fixed on `fix/ci-oidc-and-yaml-rce`:** please review and merge it. It covers the YAML import RCE and the CI workflow that hands AWS admin to any fork PR.
2. **Blocks the release, needs action:** the AWS key from `config.py` (commit 9452476) must be deactivated and replaced by an IAM role before go-live. The platform team does this, and I will pair with you.
3. **Blocks the release, small code changes:**
   - parameterise the search query (`app.py:79`)
   - add auth to `/api/quotes/import`
   - remove `COPY .env` and add a `.dockerignore`
   - attach a dedicated app SG instead of the DB SG
4. **Can wait until Wed 13 Jan 2027:** base image `python:3.12-slim` running as non-root, IMDSv2 + an instance role + encrypted volume, S3 Block Public Access, removing paramiko, dependency bumps.
5. **Can wait until the Postgres move (end of Q1 2027):** the DB SG restricted to the app SG on 5432.

## 5. CI gate

| Scanner | When | Blocks the merge when | Why this threshold |
|---|---|---|---|
| gitleaks (git, PR range) | every PR + push protection | any finding | A leaked secret is never noise. A false positive costs one reviewed line |
| Trivy fs (dependencies) + pip-audit | every PR | **CRITICAL/HIGH with a fix available**, in `requirements.txt` only | Unfixable or dev-only findings do not block, so the gate does not fail on rows 12 and 13 |
| Bandit | every PR | HIGH severity **and** HIGH confidence, new findings only (baseline file) | Row 14 alone shows why medium/low confidence would be noise |
| checkov / Trivy misconfig (Terraform, Dockerfile) | PRs touching `infra/` or `Dockerfile` | a short allow-list of checks that matter: public S3, `0.0.0.0/0` ingress, IAM `*`, IMDSv1, root user | The full ruleset is row 18 noise |
| Trivy image | on push to main, before the image is pushed | CRITICAL/HIGH with a fix | It needs the built image |
| Full scans (all severities, all history, image re-scan in ECR) | nightly schedule, results to the backlog | never blocks | New CVEs appear without code changes |

**Marking a false positive without switching the gate off:**
- Add one entry to `.gitleaksignore` (by fingerprint), `.trivyignore` (by CVE ID), or a `# nosec B324` / `#checkov:skip=CKV_…` comment on the exact line.
- Each entry carries a reason and an **expiry date** (`exp:` for `.trivyignore`).
- These files are in `CODEOWNERS` for the security owner (me), so a suppression is a reviewed change, visible in `git log`.
- Expired entries fail the nightly job, so suppressions get looked at again.
