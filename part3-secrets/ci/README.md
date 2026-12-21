# Part 3, task 7: from pull request to production

1. **PR in `orders-api`:** the `verify` job builds, tests, runs gitleaks and Trivy, with no AWS access and a read-only token. **A leaked secret or a fixable HIGH/CRITICAL in the image fails the check, and branch protection blocks the merge.**
2. **Merge to `main`:** `publish` runs in the protected `production` environment. Its OIDC token is valid only for `gha-orders-api-push`, which can push to one ECR repository. The image is pushed under an immutable SHA tag, and ECR scanning keeps re-checking it after the push.
3. **Staging:** a bot PR in `platform-gitops` pins the new **digest** in the staging overlay. CI checks it (kubeconform, and policy that rejects `Secret` objects and unpinned images). It merges automatically, and Argo CD project `orders` syncs it into `orders-staging` only.
4. **Prod:** an orders lead opens or approves the promotion PR to the prod overlay. CODEOWNERS requires the lead's review, and the platform team's review for anything outside `apps/orders-*`. Argo CD syncs it inside the prod sync window.
5. **Where things are stopped:**
   - Secrets: gitleaks on the PR, GitHub push protection, and the AppProject, which refuses `Secret` kinds.
   - A bad image: Trivy in CI and ECR scan before staging; only digests from our ECR are deployed.
   - A bad change that got through: Argo CD rollback or `git revert` by the `prod-deployer` role.
