# Part 1, task 6: safe rollout

**Principle:** Pro has no log-only action, so every rule gets a **dry run on data before it blocks**. I replay its expression over the last 7 days of exported edge logs (`replay_rules.py`) and over Security Events. A rule blocks only when the replay shows zero legitimate matches. Changes ship one group at a time through Terraform, and **each rollback is one variable or one line, applied in under a minute**.

**Watched throughout (dashboard + alert):**
- 403/429 rate for `LearnApp/` and plain `okhttp/` User-Agents.
- Login success rate.
- Media download success.
- Matches per rule in Security Events.
- Support tickets.

## Day 0: incident first (not a WAF change)

Isolate and rebuild the blog VM, and rotate the DB password and AWS key it held (F-1). Reset the 4 taken-over accounts (F-3).

## Step 1, day 0: rules that only remove blocking or only match attacks

- Fix #9 (okhttp downloader) and raise the login limit to 100/min. Both *reduce* blocking.
- Add #1 (PHP in uploads), #6 (JNDI) and #4 (IOC list).
- Merge #2 (same matches as the four old rules).
- Re-enable #3 xmlrpc after marketing names the plugin that needs it. If one does, allow only its source first.

**Check:** the 85 daily downloader 403s fall to zero, and there are no new 403s for app User-Agents. **Rollback:** `enabled = false` on the rule, or revert the commit.

## Step 2, day 1: abuse controls

Add #10 (ASNs on auth/vouchers), the voucher rate limit, and #12 (challenge on all wp-login methods).

**Check:**
- Replay shows no app logins from AS64501/64503.
- The voucher limit never fires for app UAs. Watch it at 07:00 to 10:00 UTC, the school hours.

**Rollback:** remove the ASN from `abusive_asns`, or raise `requests_per_period`.

## Step 3, days 1 to 7: give the API back to the Managed Ruleset

1. Set `api_managed_waf_skip_paths` to every API path **except `/api/v1/search`**. Search is attacked (F-2), and its users only send short query strings.
2. Each day, remove 2 or 3 paths from the list, lowest traffic first. The login and media paths go last.

**Check:** managed-rule events on `/api/` grouped by path and User-Agent. Any hit on an app User-Agent is a false positive.

**Rollback:** put the path back in the list. Better still, override only the single managed rule ID that misfires.

**Switch to blocking:** this already blocks. The list is empty once a path has run 48 hours without app false positives.

## Step 4, week 2: network path (NETWORK.md)

1. **SSL Full (strict).** First check that every origin presents a valid certificate (`curl --resolve`). **Rollback:** `ssl = "full"`.
2. **Admin and blog tunnels.** Run cloudflared next to the existing path, test via Access, then switch the DNS CNAME. **Rollback:** revert the DNS record (proxied, so it takes effect immediately). Only after a week without rollback, remove the blog's public IP and inbound rules and the admin Ingress.
3. **API.**
   1. Read the ALB access logs for 7 days to find non-Cloudflare clients, and move the QA builds to `api-qa`.
   2. Enable Authenticated Origin Pulls. This is harmless while the ALB ignores the certificate.
   3. Set the ALB mTLS to **`passthrough`**, which logs the client certificate and rejects nothing.
   4. When 100% of requests carry our certificate for 48 hours, switch to **`verify`**.
   5. Then apply the prefix-list SG.

   **Rollback:** mTLS back to `passthrough`, or re-add the old 443 rule. The SG is changed in place, because its name and description are unchanged.

## Not now

- A Tunnel for the API, revisited after a quarter.
- Bot Management, which is Enterprise only.
