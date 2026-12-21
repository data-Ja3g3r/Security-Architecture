# Part 1, task 6: safe rollout

**Principle:** Pro has no log-only action, so each rule is first **dry-run on data**: its expression is replayed over 7 days of exported logs (`replay_rules.py`) and Security Events. It blocks only if there are zero legitimate matches. Changes ship one group at a time through Terraform, and **each rollback is a one-line change**.

**Watched throughout (with alerts):**
- 403 and 429 rate for `LearnApp/` and plain `okhttp/` User-Agents
- login success rate
- media download success
- matches per rule
- support tickets

## Day 0: incident first

Rebuild the blog and rotate its secrets (F-1). Reset the 4 taken-over accounts (F-3).

## Step 1, day 0: rules that only remove blocking or only match attacks

- Fix #9 (okhttp downloader) and raise the login limit to 100. Both *reduce* blocking.
- Add #1 (PHP in uploads), #4 (IOC list) and #6 (JNDI). Merge #2, which has the same matches as before.
- Re-enable #3 xmlrpc once marketing names the plugin that needs it. If one does, allow only its source.

**Check:** the downloader 403s fall to zero, and there are no new 403s for app User-Agents. **Rollback:** set `enabled = false`, or revert the commit.

## Step 2, day 1: abuse controls

Add #10 (ASNs on auth and vouchers), the voucher rate limit, and #12 (all wp-login methods).

**Check:** the replay shows no app logins from AS64501 or AS64503, and the voucher limit never fires for app User-Agents during school hours (07:00 to 10:00 UTC). **Rollback:** remove the ASN from the list, or raise `requests_per_period`.

## Step 3, days 1 to 7: give the API back to the Managed Ruleset

- Set `api_managed_waf_skip_paths` to every API path **except `/api/v1/search`**, which is under attack (F-2).
- Each day, remove 2 or 3 paths, lowest traffic first. Login and media go last.

**Check:** managed-rule hits on `/api/` by path and User-Agent. A hit on an app User-Agent is a false positive. **Rollback:** put the path back, or better, override only the misfiring managed rule. **Blocking:** a path leaves the list after 48 hours with no false positives on app traffic.

## Step 4, week 2: network path (NETWORK.md)

1. **Full (strict).** Check every origin certificate with `curl --resolve` first. **Rollback:** `ssl = "full"`.
2. **Admin and blog tunnels.** Run them alongside the current path, test via Access, then switch the CNAME. **Rollback:** revert the DNS record, which takes effect at once. Remove the blog's public IP and the admin Ingress only after a quiet week.
3. **API:**
   1. Find direct clients in 7 days of ALB logs; move QA builds to `api-qa`.
   2. Enable Authenticated Origin Pulls (harmless until the ALB checks it).
   3. Set ALB mTLS to **`passthrough`**, which logs the certificate and rejects nothing.
   4. After 48 hours at 100% with our certificate, switch to **`verify`**.
   5. Then apply the prefix-list SG.

   **Rollback:** `passthrough`, or re-add the 443 rule (the SG changes in place).

## Deliberately later

- A Tunnel for the API, after a quarter.
- Bot Management, which is Enterprise only.
