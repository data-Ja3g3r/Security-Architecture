# Part 3, task 4: zero-downtime rotation of the orders-api DB password

## Approach in one paragraph

orders-api reads the password once at start and never retries (CONTEXT.md). So the database must keep accepting the credential a running pod holds, until that pod has been replaced.

**Alternating-user rotation** gives exactly that. Two DB users exist, `orders_app` and `orders_app_clone`, with the same rights. Each rotation sets a new password on the user *not* in use and makes it `AWSCURRENT`. The user the running pods use is not touched for another full interval (30 days).

The pods pick up the new value like this:
1. External Secrets re-reads the secret every 5 minutes and updates the Kubernetes Secret `orders-api-db` (user and password together).
2. Reloader sees the change and does a rolling restart, one pod at a time, never below 3 ready.
3. A new pod becomes ready only after `/ready` has opened a fresh DB connection with the new credential. A wrong credential therefore stalls the rollout while the old pods keep serving.

Manifests are in `k8s/` and Terraform in `terraform/rotation.tf`.

## Why not the single-user rotation from the AI draft

Single-user rotation changes the one password in the database immediately. From that second, every **new** connection from the 3 running pods fails: pool refills, replaced idle connections, scaling. That lasts until ESO refreshes (up to 1 h in the draft) and Reloader restarts the pods.

`maxUnavailable: 0` does not help, because the *old* pods are the ones failing. The draft's rollback, moving `AWSPREVIOUS` back, does not work either: that password no longer exists in the database.

## Prerequisites (one-time, before the first rotation)

- **App:**
  - `/ready` must open a new DB connection, not a pooled one.
  - `DB_USER` must come from the Secret. Today it is a literal `orders_app` in `deployment.yaml` line 21-22, and it would pair the clone's password with the wrong user.
- **DB:** grant table privileges to a group role `orders_rw`, and make both users members, so future migrations cover both users. The rotation Lambda copies the grants only once, when it creates the clone.
- **Inventory:** confirm that nothing else logs in as `orders_app` (cron jobs, BI, the psql habits of the people who could read the "prod secrets" note). Use `pg_stat_activity` over a week, grouped by `client_addr` and `application_name`.
- **Platform:** RDS `max_connections` has room for 80 app connections, which is 4 pods × 20 during a surge.

## Migration and first rotation, in order

| # | Step | Check before moving on | Rollback |
|---|---|---|---|
| 1 | `terraform apply` (`rotate_immediately = false`, so nothing rotates yet) | Plan shows no IAM wildcards; secret has no value | `terraform destroy` of the new resources |
| 2 | Platform admin writes the **current** credentials into the secret, from the existing Kubernetes Secret, through the CLI and never through chat: `aws secretsmanager put-secret-value --secret-id prod/orders-api/db --secret-string file://db.json` (JSON with `username=orders_app`, host, port, dbname, password) | `aws secretsmanager describe-secret` shows one version with `AWSCURRENT` | none needed |
| 3 | Apply `k8s/serviceaccounts.yaml`, `secretstore.yaml`, `externalsecret.yaml` | `kubectl -n orders get externalsecret orders-api-db` shows `SecretSynced=True`. The new Secret's hash equals the old one's: `kubectl get secret … -o json \| jq -r '.data.DB_PASSWORD' \| sha256sum` | delete the 3 objects |
| 4 | Roll out the new `deployment.yaml`. Same credentials, new Secret, so a plain rolling restart | 3/3 ready, error rate flat | `kubectl rollout undo` (old Secret still exists) |
| 5 | **First rotation**, in a low-traffic window: `aws secretsmanager rotate-secret --secret-id prod/orders-api/db`. The Lambda creates `orders_app_clone` with a new password and moves `AWSCURRENT` to it. **`orders_app` is unchanged and still works.** | Lambda log ends with `finishSecret`; `describe-secret` shows `AWSCURRENT` and `AWSPREVIOUS` | `update-secret-version-stage` back to the previous version. This is safe, because `orders_app`'s password is unchanged |
| 6 | Within 5 min ESO updates the Secret, and Reloader replaces the pods one by one | `kubectl rollout status deploy/orders-api` completes; every pod's `startTime` is after the rotation; `DB_USER` is `orders_app_clone` | Stalled rollout = old pods still serve. Fix forward or do the step 5 rollback |
| 7 | **Second rotation, early (same day).** The old `orders_app` password was copied into a password-manager note readable by every engineer and sent in chat, so it must die. This rotation sets a new password on `orders_app` (the user not in use), and **this is the step at which the old credential stops working**. `AWSCURRENT` then points to `orders_app` with its new password, and the pods move back to it with one more rolling restart (as in step 6) | The checks below, all green | Before it: abort. After it: pods use the clone user and are unaffected |
| 8 | Delete the hand-made Secret `orders-api-secrets` and the password-manager note | `kubectl get secret orders-api-secrets` → NotFound | not needed |

## What I check before the old credential stops working (step 7 and every scheduled rotation)

1. **Every pod runs on the current version.** The pod start times are later than the `AWSCURRENT` version's `CreatedDate`, and the rollout is complete:
   ```sh
   aws secretsmanager describe-secret --secret-id prod/orders-api/db --query 'VersionIdsToStages'
   kubectl -n orders get pods -l app=orders-api -o custom-columns=NAME:.metadata.name,START:.status.startTime
   ```
2. **Nobody is logged in as the user about to be rotated.** This expects 0 rows. Non-zero means a pod, a job or a person still uses it:
   ```sql
   SELECT usename, client_addr, application_name, count(*)
   FROM pg_stat_activity WHERE usename = 'orders_app' GROUP BY 1,2,3;
   ```
3. **ESO is healthy.** `SecretSynced=True` and a last sync under 10 min ago. An unhealthy ESO would mean the next rotation is never picked up.
4. **No authentication failures** in the RDS Postgres log (`password authentication failed for user`) since the last rotation.

## Steady state

- The Lambda rotates every 30 days, and the users alternate.
- Each password is valid for 60 days, and the pods move to the new one within minutes.
- **Alerts:**
  - ExternalSecret not synced for more than 30 min.
  - Deployment rollout stuck for more than 15 min.
  - Any connection as the "previous" user more than 24 h after a rotation.
  - Rotation Lambda error.
- Any of these alerts means the next rotation is at risk, and there are 30 days to fix it.
