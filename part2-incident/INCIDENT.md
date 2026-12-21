# Part 2: leaked AWS key for `svc-report-export`

## Summary

- **Confirmed breach of personal data:** an attacker used the leaked key 7 minutes after it was pushed. They downloaded **4 daily exports of all user accounts** (name, email, country, subscription status), about 48 MB each, on 7, 8 and 9 Jul.
- **They kept their own way back in:** at 09:25 on 7 Jul they **created a second access key** (`AKIAI44QH8DHBEXAMPLE`). They used it every night about an hour after our job, to collect the fresh export.
- **What failed for them:** privilege escalation, new users, EC2 crypto-mining and changing the bucket policy were all denied.
- **Containment does not need to wait:** both keys can be cut off without stopping the nightly job, using an IP-conditioned deny (step 3).

## 1. Scope and timeline (UTC)

Source: `cloudtrail.jsonl`, 40 events from 4 Jul to 9 Jul 06:00. I filtered by `sourceIPAddress`, `userAgent` and `accessKeyId`:

```sh
jq -r '[.eventTime,.sourceIPAddress,.userIdentity.accessKeyId,.eventName,(.errorCode//"OK"),
        (.requestParameters|tostring),(.additionalEventData.bytesTransferredOut//"")]|@tsv' cloudtrail.jsonl | sort
```

| Time | Who (IP, key, client) | What | Result |
|---|---|---|---|
| 4–9 Jul, 02:00–02:07 daily | **Job**: `192.0.2.200`, key `…7EXAMPLE`, `aws-sdk-go-v2 … app/report-exporter#2.3.1` | `ListObjects reports/`, `PutObject reports/<date>.csv`, `PutObject exports/users-<date>.csv.gz` | OK (legitimate) |
| 7 Jul 09:12:03 | dev-intern | Commit `4f1c2a9` with key + secret pushed to a public repo | |
| **7 Jul 09:19:44** | **Attacker A**: `198.51.100.23`, key `…7EXAMPLE`, `aws-cli/2.15.30 … kali` | `GetCallerIdentity` (key validated, **7m41s after push**) | OK |
| 09:20:24–09:21:54 | A | Recon: `ListUsers` ✗, `GetUser` ✓, `ListAttachedUserPolicies` ✗, `ListAccessKeys` ✓, `ListBuckets` ✓, `DescribeRegions` ✗ | mixed |
| 09:22:14, 09:22:22 | A | `RunInstances` 4× `p3.2xlarge` (GPU, likely crypto-mining) | Denied |
| 09:23:34–09:24:44 | A | `ListObjects exports/`, **`GetObject users-2026-07-06.csv.gz` (48,213,077 B) and `users-2026-07-07.csv.gz` (48,302,911 B)**, `ListObjects reports/` | **OK: data stolen** |
| **09:25:24** | A | **`CreateAccessKey` → `AKIAI44QH8DHBEXAMPLE`** (persistence) | **OK** |
| 09:25:56–09:26:25 | A | `AttachUserPolicy AdministratorAccess`, `CreateUser support-backup`, `PutBucketPolicy learnapp-user-exports` | Denied |
| 09:35:02 | **B**: `203.0.113.99`, key `…7EXAMPLE`, `Boto3/1.34.51 … Python/3.12.1 Linux/5.15.0` | `GetCallerIdentity` | OK |
| 8 Jul 03:10:05–03:10:34 | **C**: `203.0.113.201`, **key `…HBEXAMPLE`**, same Boto3/Python/kernel fingerprint as B | `GetCallerIdentity`, `ListObjects exports/`, **`GetObject users-2026-07-08.csv.gz` (48,391,450 B)** | **OK: data stolen** |
| 9 Jul 03:12:41 | C | **`GetObject users-2026-07-09.csv.gz` (48,455,012 B)** | **OK: data stolen** |
| 9 Jul 06:00 | us | Incident discovered (secret-scanning alert unread for 45 h) | |

**How I told the job from the attacker.** All four signals agree, and every event falls cleanly on one side:
- **Source IP:** the job only ever comes from its NAT, `192.0.2.200`.
- **Client:** the job's SDK user agent carries `app/report-exporter#2.3.1`.
- **Time:** the job runs only between 02:00 and 02:08.
- **Behaviour:** the job never reads `exports/`, never calls IAM, and never uses the second key.

**B and C are probably the same actor.** They share an identical toolchain fingerprint, and C holds the key that A created. B may be A's automation, or a second party that found the public key. I treat B as hostile until shown otherwise.

**Remaining risk:**
- The attacker key `…HBEXAMPLE` is **still active**. The next pull is expected around 03:10 on 10 Jul.
- The original key is still valid and still public: in clones, forks and GitHub caches. Removing the commit does not un-leak it.
- **Personal data of all users (EU and UK) is in an attacker's hands.** That is a reportable breach (see section 4).
- The export only covers this one user. The attacker IPs must be searched account-wide.
- Any **older** exports in `exports/` were listed (09:23:34), so the attacker knows they exist, but there is no `GetObject` for them in this export.
- The `SelfManageKeysCompanyBaseline` statement (CONTEXT.md policy) exists on other service users too, so every one of them can mint its own persistence key.

### MITRE ATT&CK enrichment

The kill chain maps to the Enterprise Cloud matrix as follows. Each row is backed by the CloudTrail event named in it.

| Tactic | Technique | Evidence (event, time UTC) | Outcome | Control / detection |
|---|---|---|---|---|
| Credential Access | T1552.001 Unsecured Credentials: Credentials In Files | key in `report-exporter/config/local.env`, public commit 7 Jul 09:12 | succeeded | gitleaks pre-commit + push protection; alert routing |
| Initial Access | T1078.004 Valid Accounts: Cloud Accounts | `GetCallerIdentity` 09:19:44 from `198.51.100.23` | succeeded | `detection.sql` (unapproved source) |
| Discovery | T1087.004 Account Discovery: Cloud Account | `GetUser` ✓, `ListUsers` ✗, `ListAccessKeys` ✓ 09:20 | partial | same rule |
| Discovery | T1069.003 Permission Groups Discovery: Cloud Groups | `ListAttachedUserPolicies` 09:20:45 | denied | least privilege |
| Discovery | T1619 Cloud Storage Object Discovery | `ListBuckets` 09:21:22, `ListObjects` 09:23:34 | succeeded | remove `s3:ListAllMyBuckets` |
| Discovery | T1580 Cloud Infrastructure Discovery | `DescribeRegions` 09:21:54 | denied | least privilege |
| Impact | T1496 Resource Hijacking (compute) | `RunInstances` 4× `p3.2xlarge` 09:22 | denied | SCP region/instance limits, GuardDuty |
| Collection | T1530 Data from Cloud Storage | `GetObject` exports 7, 8, 9 Jul (≈193 MB) | **succeeded** | deny `GetObject` for writers; S3 data-event alerting |
| Persistence | T1098.001 Account Manipulation: Additional Cloud Credentials | `CreateAccessKey` 09:25:24 → `…HBEXAMPLE` | **succeeded** | SCP deny `iam:CreateAccessKey`; critical alert in `detection.sql` |
| Privilege Escalation | T1098.003 Additional Cloud Roles | `AttachUserPolicy AdministratorAccess` 09:25:56 | denied | same |
| Persistence | T1136.003 Create Account: Cloud Account | `CreateUser support-backup` 09:26:04 | denied | same |
| Exfiltration | T1537 Transfer Data to Cloud Account | `PutBucketPolicy learnapp-user-exports` 09:26:25 | denied | S3 Block Public Access, SCP |

**MITRE ATLAS does not apply here, and I did not force a mapping.** No AI or ML system was targeted or used. The GPU instances (`p3.2xlarge`) were most likely meant for crypto-mining, which is T1496 above. ATLAS is used where AI is genuinely in the attack surface: the agent-instruction supply chain in Part 3 (`part3-secrets/ci/SCANNER-CHECKS.md`). The full cross-framework view, including NIST CSF 2.0, SOC 2, ISO 27001 and incident KRIs, is in [`COVERAGE.md`](../COVERAGE.md).

## 2. Containment and rotation plan

The goal is to cut the attacker off within the hour, while the 02:00 job keeps working tonight. The end state is a job with **no long-lived key**.

1. **Open the incident and preserve evidence (T+0).** Copy the full CloudTrail trail, S3 server access logs and the event history to the log archive. Record both key IDs. Nothing is deleted before this is done.
2. **Deactivate the attacker's key `AKIAI44QH8DHBEXAMPLE` (T+10 min).**
   - `aws iam update-access-key --user-name svc-report-export --access-key-id AKIAI44QH8DHBEXAMPLE --status Inactive`
   - *Check before:* CloudTrail shows the job never used this key, because every `192.0.2.200` event is `…7EXAMPLE`. No outage is possible.
   - It is deactivated, not deleted, so it stays reversible and auditable.
3. **Cut the leaked key off everywhere except the job's NAT. ← access is cut here (T+20 min).** Add an inline policy to the user:
   ```json
   {"Version":"2012-10-17","Statement":[
     {"Sid":"DenyOutsideJobNat","Effect":"Deny","Action":"*","Resource":"*",
      "Condition":{"NotIpAddress":{"aws:SourceIp":"192.0.2.200/32"},"Bool":{"aws:ViaAWSService":"false"}}},
     {"Sid":"DenyKeySelfManagement","Effect":"Deny",
      "Action":["iam:CreateAccessKey","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"*"},
     {"Sid":"DenyReadingExports","Effect":"Deny","Action":"s3:GetObject",
      "Resource":"arn:aws:s3:::learnapp-user-exports/*"}]}
   ```
   - *Check before:*
     - Every legitimate event in 5 days came from `192.0.2.200` over the public endpoint, so there is no VPC endpoint whose private source IP would trip the deny.
     - The job never calls `GetObject` on exports.
     - Because this is an explicit deny, it also covers any session tokens derived from the user. I searched for `GetSessionToken`, `AssumeRole` and `GetFederationToken` in the export and found none.
   - *Check after:* run `GetCallerIdentity` with the leaked key from a laptop and expect AccessDenied.
4. **Build the replacement identity (day 1).**
   - Create the IAM role `report-exporter` with an instance profile on the job's EC2 VM. If the VM is not EC2, use IAM Roles Anywhere.
   - Scope it to least privilege: `s3:PutObject` on `learnapp-reports-prod/reports/*` and `learnapp-user-exports/exports/*`, and `s3:ListBucket` on `learnapp-reports-prod` with prefix `reports/`. No `ListAllMyBuckets`, no IAM.
   - Remove both key lines from the job's config file, so the SDK uses the default credential chain (the instance role).
5. **Test the new identity outside the job window (day 1, afternoon).**
   - Run the job by hand with `REPORT_DATE` set to a test prefix, or in its dry-run mode.
   - *Check:* the CloudTrail events show `assumed-role/report-exporter`, the objects land, and nothing uses `…7EXAMPLE`.
   - *Rollback:* put the key back in the config. Step 3 keeps it working from the NAT.
6. **Nightly run on the role (10 Jul 02:00).**
   - *Check:* both buckets have today's objects by 02:10, Finance and Customer Success confirm their reports, and the two enterprise exports are delivered.
   - The on-call engineer watches the run, with step 5's rollback ready.
7. **Deactivate the leaked key `AKIAIOSFODNN7EXAMPLE` (10 Jul, after the successful run).**
   - *Check before:* `aws iam get-access-key-last-used` shows no use after the switch to the role.
8. **Delete both keys and the IAM user. ← credentials are deleted here (17 Jul).**
   - *Check before:* 7 nightly runs succeeded on the role, the keys stayed inactive with no `AccessDenied` from the job, and forensics confirm the evidence is preserved.
   - This step is irreversible, which is why it comes last.
9. **Account-wide scope check (in parallel, day 1).**
   - Use Athena over the org trail to find any event from `198.51.100.23`, `203.0.113.99` or `203.0.113.201`, or with either key ID, in any region.
   - Check `learnapp-user-exports` for objects, ACLs or policy changes that the job did not make.
   - Review the retention of old exports, and delete what is not needed. Ninety days of full user exports is a liability.
10. **Fix the causes (week 1).**
    - Route GitHub secret-scanning alerts to the security on-call channel instead of a mailbox, and enable push protection.
    - Remove `SelfManageKeysCompanyBaseline` from all service users. An SCP denies `iam:CreateAccessKey` outside the platform role.
    - Deploy the detection in `detection.sql`.
    - Add a gitleaks pre-commit hook.
    - Run a blameless review with the developer. The process failed, not the intern.

## 3. Detection

`detection.sql` (Athena) alerts on any call by a `svc-*` IAM user from a source that is not on that user's approved list. It also alerts on any IAM or bucket-policy change by a service user, from any source.

**Testing the rule.** I ran it unchanged in DuckDB over the provided export, with a view that maps the export to Athena's column names:

```python
con.execute("""CREATE VIEW cloudtrail_logs AS SELECT eventTime AS eventtime, userIdentity AS useridentity,
  sourceIPAddress AS sourceipaddress, userAgent AS useragent, eventSource AS eventsource,
  eventName AS eventname, errorCode AS errorcode FROM read_json_auto('cloudtrail.jsonl')""")
```

The result is **22 alerts: all 22 attacker events and none of the 18 job events.** The first alert is at **07 Jul 09:19:44**, 45 hours before discovery. In production, alerts are grouped by user and source IP, so this is one page, not 22.

## 4. Update to my manager

1. On 7 Jul a report-export AWS key was pushed to a public GitHub repo. Within 8 minutes an attacker used it, and downloaded our daily user exports (name, email, country, subscription status of all users) on 7, 8 and 9 Jul.
2. Their attempts to take over the account, create users and run servers all failed. No customer-facing system was changed.
3. Done: both keys are blocked except from the job's own server, so the attacker has no access and tonight's reports still run. Pending: moving the job to keyless access tonight, then deleting the keys, and an account-wide check.
4. This is a personal-data breach affecting EU and UK users. The DPO and Legal must assess notification to the regulators within 72 hours of discovery, which means by **12 Jul 06:00 UTC**, and whether to notify users.
5. Please also inform the two enterprise customers through their account managers, because their users are in the exports, and the engineering lead for the secret-scanning and key-policy fixes.
