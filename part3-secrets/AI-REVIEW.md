# Part 3, task 8: review of the AI-generated design (`ai-draft/`)

**Verdict: request changes, do not merge.**
- The IAM in this draft lets **any pod in the cluster read every production secret**, and lets **any branch or pull request in the GitOps repo push images**.
- The rotation plan causes the outage it claims to prevent.
- The rotation it describes is not configured in the Terraform at all.

"It validates" only means the syntax is correct.

## Blocking issues

### B1. IRSA trust has no `sub` condition: every service account can assume the role
`ai-draft/terraform/main.tf:43-49`: the condition checks only `:aud = sts.amazonaws.com`, and every projected service-account token in the cluster has that audience.
- **Attacker:** any pod in any namespace (a compromised dependency in an unrelated service) calls `AssumeRoleWithWebIdentity` and gets the secrets role.
- **Fix:**
```diff
         Condition = {
           StringEquals = {
             "${local.eks_issuer}:aud" = "sts.amazonaws.com"
+            "${local.eks_issuer}:sub" = "system:serviceaccount:orders:orders-api-eso"
           }
         }
```

### B2. Reads every production secret, not only orders-api's
`main.tf:65`: `secret:prod/*`. Together with B1, this gives every pod the payments PSP key and all other services' credentials.
- **Fix:**
```diff
-        Resource = "arn:aws:secretsmanager:eu-west-1:${local.account_id}:secret:prod/*"
+        Resource = "arn:aws:secretsmanager:eu-west-1:${local.account_id}:secret:prod/orders-api/*"
```
- Add `kms:ViaService = secretsmanager.eu-west-1.amazonaws.com` to the `kms:Decrypt` statement (`:67-71`), so the role cannot use the key directly.

### B3. GitHub OIDC trust accepts any branch, pull request or environment
`main.tf:97-99`: `StringLike sub = "repo:learnapp/platform-gitops:*"` matches `…:ref:refs/heads/any-branch`, `…:pull_request` and every environment.
- **Attacker:** anyone with write access pushes a branch whose workflow assumes `gha-deploy` and pushes a backdoored `orders-api` image. No review is needed.
- **Fix:** trust exactly `repo:<repo>:environment:production`, with `StringEquals`, and protect that environment (main only, required reviewers). Also, the image should be pushed by the **app** repository. The GitOps repo only holds manifests.
```diff
-          StringLike = {
-            "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:*"
-          }
+          StringEquals = {
+            "token.actions.githubusercontent.com:sub" = "repo:learnapp/orders-api:environment:production"
+          }
```

### B4. ClusterSecretStore with the controller's identity defeats per-service scoping
`ai-draft/k8s/external-secrets.yaml:2-15`: a cluster-wide store that authenticates as `external-secrets/external-secrets`.
- **Attacker:** anyone allowed to create an `ExternalSecret` in *any* namespace references this store and copies any secret the controller can read (B2) into their namespace.
- The draft also never shows which IAM role that service account uses. The role it creates is named `orders-api-irsa`, but nothing links the two. Either the store does not work, or the controller has a broader role defined elsewhere.
- **Fix:** a namespaced `SecretStore` in `orders` that authenticates as `orders-api-eso` (see `k8s/secretstore.yaml`). Developers may create ExternalSecrets, and only the platform team may create stores.

### B5. Single-user rotation causes an outage with this app, and the stated rollback does not work
`ai-draft/ROTATION.md:3-6`.
- **Outage:** single-user rotation changes the database password at once. The 3 running pods keep reading the old one and cannot open new connections until ESO refreshes (up to 1 h, `:2`) and Reloader restarts them.
- `maxUnavailable: 0` (`:4`) does not help, because it is the old pods that fail.
- **Rollback:** restoring `AWSPREVIOUS` (`:5`) puts back a password that no longer exists in the database.
- **Fix:** use alternating users (`SecretsManagerRDSPostgreSQLRotationMultiUser`) and a refresh of about 5 min. Read `DB_USER` from the secret, and add a readiness probe that opens a new connection (see `ROTATION.md`).

### B6. The rotation it describes is not in the code
There is no `aws_secretsmanager_secret_rotation`, no rotation Lambda, and no Reloader annotation on any Deployment. `ai-draft/README.md` says "zero-downtime rotation", but merging this gives no rotation at all.
- **Fix:** add the rotation resources (`terraform/rotation.tf`) and the Deployment changes (`k8s/deployment.yaml`).

### B7. No migration path for the running service
The draft writes Secret `orders-db` (`external-secrets.yaml:28`), while orders-api reads `orders-api-secrets` with keys set by hand. Nothing moves the current value into Secrets Manager or switches the Deployment over.
- **Fix:** follow the ordered steps 1-4 in `ROTATION.md`, which use the same credential and are reversible at each step.

## Should fix (not blocking on its own)

- **The ECR push role lives in the GitOps repo trust** (`main.tf:83-128`). Build and push belong to the app repository's workflow (see B3).
- **`aws_iam_openid_connect_provider.github`** (`:77-81`) fails to apply if the account already has one for that URL, which is likely, because `gha-deploy` exists. Import it or use a data source.
- **No resource policy on the secret.** IAM alone decides, and today `gha-deploy` has `secretsmanager:*` on `*`. Add a deny-except-reader resource policy (`terraform/secret.tf`).

## Looks suspicious, is fine

- **Key policy `root` + `kms:*`** (`main.tf:19-24`). This is the AWS default. It does not grant anything by itself: it lets IAM policies in the account decide. It is acceptable here. I still tightened it in my version, so that the key policy alone tells you who can decrypt.
- **The hard-coded `thumbprint_list`** (`:80`). It is GitHub's published value, and AWS no longer relies on it for GitHub's OIDC endpoint. It is harmless.
- **`ecr:GetAuthorizationToken` on `Resource = "*"`** (`:115-116`). That API has no resource-level permissions, so `*` is required.
- **`secretsmanager:DescribeSecret` next to `GetSecretValue`** (`:64`). ESO uses it to read version metadata. It reveals no values.
- **The hard-coded account id and the `EXAMPLE` issuer** (`:5-6`). Account ids are not secrets, and the issuer is a placeholder.
- **`external-secrets.io/v1beta1`** (`external-secrets.yaml:2,17`). It works on the ESO versions that still serve it. Newer releases use `v1`, so check the installed version rather than reject it.

## How we use AI for security work

- AI drafts go through the same policy-as-code gate as human code.
- Add a CI check (checkov or OPA) that fails any IRSA or OIDC trust policy without an exact `sub`, and any IAM resource ending in `/*` across services.
- The author must attach a short "who can assume / who can read" table to the PR, which the reviewer checks line by line.
