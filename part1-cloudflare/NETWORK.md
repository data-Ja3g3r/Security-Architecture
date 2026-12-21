# Part 1, task 5: network path through the WAF

## Summary

Today the WAF is optional: every origin can be reached without Cloudflare. In the target design, **each origin accepts only traffic that came through our Cloudflare zone**.
- **Public API:** the ALB accepts only Cloudflare IPs, and only those presenting our origin-pull client certificate.
- **Blog and admin-tool:** they have no inbound port at all. They are published through Cloudflare Tunnels, and staff reach them through Cloudflare Access with Google Workspace SSO.

## Ways around Cloudflare today

| # | Path that bypasses the WAF | Evidence |
|---|---|---|
| B1 | **ALB AWS hostname / IPs, port 443, from anywhere** | `alb-sg.tf` (original) ingress `0.0.0.0/0`; CURRENT.md "Anyone on the internet" |
| B2 | **ALB discoverable**: it serves the `*.learnapp.example` certificate to any client, so certificate scanners (Censys, Shodan) link its IPs to our domain | CURRENT.md facts |
| B3 | **`admin.learnapp.example` via the same ALB**, with host header `admin.learnapp.example` sent straight to the ALB. Its login has local accounts and no MFA | CURRENT.md diagram |
| B4 | **Blog EC2 public IP `198.51.100.40`, ports 80/443** | `alb-sg.tf` (original) `wp_blog` ingress; CURRENT.md |
| B5 | **SSH to the blog VM from the whole internet** | `wp_blog` ingress 22 `0.0.0.0/0` |
| B6 | **Any Cloudflare customer's zone**: if we only allowlisted Cloudflare IPs, an attacker could point their own Cloudflare zone, with no WAF, at our origin | Design gap in the obvious fix |
| B7 | **Mobile QA builds call the ALB hostname directly** ("test without Cloudflare"), which keeps B1 in use and makes closing it look like an outage | CURRENT.md |

What else I would not accept:
- **SSL mode Full, not Full (strict).** Cloudflare accepts any origin certificate, including self-signed, so a man in the middle between Cloudflare and AWS goes unnoticed.
- **Customer and staff traffic share one ALB**, which gives a bigger blast radius and admin-tool on the public internet.
- **admin-tool uses local accounts without MFA** for 12 support staff working from home, while everyone already has Google Workspace.
- **The blog VM holds AWS keys in its environment** (FINDINGS F-1) instead of an instance role, and is already compromised.
- **"SSH for the agency" with no named owner, key or expiry.**
- **No alerting on direct-to-origin traffic.** The ALB access logs would show it, but nobody reads them.

## Target design

```mermaid
flowchart LR
  subgraph Internet
    C[Customers: mobile apps, web app]
    S[Staff: support, marketing]
    X[Attacker / scanner]
  end

  subgraph CF[Cloudflare zone learnapp.example - trust boundary 1]
    WAF[WAF custom rules + Managed Ruleset + rate limits]
    ACC[Access: Google Workspace SSO + MFA]
    AOP[Origin pull client cert - ours, not shared]
  end

  subgraph AWS[AWS VPC - trust boundary 2]
    ALB[ALB k8s-public-ingress<br/>SG: 443 from Cloudflare prefix lists only<br/>listener mTLS verify: our CA]
    ING[ingress-nginx public] --> API[api pods]
    CFD1[cloudflared x2<br/>in EKS] --> ADM[admin-tool<br/>ClusterIP, no ingress]
    subgraph VM[EC2 wp-blog - no public IP, no inbound SG rule]
      CFD2[cloudflared] --> WP[WordPress]
    end
    SSM[SSM Session Manager]
  end

  C -->|api.learnapp.example| WAF --> AOP -->|mTLS| ALB --> ING
  C -->|www.learnapp.example/blog/*| WAF -->|tunnel| CFD2
  S -->|admin.learnapp.example| ACC --> WAF -->|tunnel| CFD1
  S -->|/blog/wp-admin, wp-login| ACC
  S -.->|agency shell access, IAM + MFA, logged| SSM -.-> VM
  X -. blocked: SG .-> ALB
  X -. no listener .-> VM
  CFD1 -. outbound 7844 .-> CF
  CFD2 -. outbound 7844 .-> CF
```

| Path | Route | How the origin refuses everything else |
|---|---|---|
| **Public API** | client → Cloudflare WAF → ALB → ingress-nginx → api pods | SG `alb-public`: 443 only from Cloudflare prefix lists (`alb-sg.tf`). ALB listener mTLS `verify` against our origin-pull CA (`alb-mtls.tf`), so another Cloudflare zone cannot present our certificate (B6). SSL Full (strict) (`cloudflare.tf`). |
| **Staff / admin** | browser → Cloudflare Access (Google SSO + MFA, `support@` group) → tunnel → cloudflared in EKS → admin-tool | admin-tool is removed from the public Ingress (ClusterIP only). cloudflared also validates the Access token (`access.required`), so a request that bypasses Access dies at the connector. Local passwords stay as a second factor until admin-tool trusts the Access JWT. |
| **Blog** | reader → Cloudflare WAF → tunnel → cloudflared on the VM → WordPress | No public IP, no inbound SG rule (`wp-blog` in `alb-sg.tf`). `/blog/wp-login.php` and `/blog/wp-admin/` sit behind Access (`marketing@` group); `admin-ajax.php` is bypassed for public pages. The agency gets SSM Session Manager (IAM user with MFA, time-boxed, session logged) instead of port 22. |

## Choice for the API: IP allowlist + Authenticated Origin Pulls (own certificate)

**Chosen:** keep the ALB. Lock it with (1) an SG allowing only Cloudflare's published ranges, kept current from the `cloudflare_ip_ranges` data source with a scheduled `terraform plan` for drift, and (2) mTLS. Cloudflare presents a client certificate from **our** private CA, configured as zone-level Authenticated Origin Pulls with our own certificate, and the ALB verifies it.

- **For:**
  - No new component on the customer path. Today's ALB, ingress and autoscaling stay as they are.
  - Each layer can be rolled out and rolled back on its own: the SG rule, mTLS `passthrough` then `verify`, and the SSL mode.
  - The rollback is a single setting each.
  - It closes B6, which an IP allowlist alone does not: Cloudflare's *shared* origin-pull certificate is presented by every customer.
- **Against:**
  - Two things to maintain: Cloudflare IP changes, and a client certificate to rotate (a 1-year certificate with a calendar reminder and an expiry alert). A missed rotation is an outage.
  - Prefix lists count against the SG rule quota.

**Rejected alternative: Cloudflare Tunnel for the API as well** (no inbound port at all, ALB internal).
- It is the stronger end state, and I use it for the blog and admin-tool, where the traffic is small.
- For the API, it puts cloudflared in the path of *all* customer traffic in a single cut-over. We would have to size it, make it highly available and watch it, and a mistake is customer downtime.
- That is too much change at once for three engineers while the mobile QA builds still depend on the ALB hostname (B7).
- I would revisit it once mTLS has run cleanly for a quarter.

## Notes for the people affected

- **Mobile QA:** before the SG change, QA builds must call a Cloudflare hostname such as `api-qa.learnapp.example`, proxied, with a WAF skip for the QA team if needed. The ALB access logs tell us who still connects directly (ROLLOUT.md step 1).
- **Support staff:** admin.learnapp.example will ask for a Google login once a day, and their existing password still works.
- **Marketing agency:** they get an AWS console role with MFA and SSM instead of an SSH key. Access is granted for a defined window.
