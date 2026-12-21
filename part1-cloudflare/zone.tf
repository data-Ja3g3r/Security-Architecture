# Cloudflare config for zone learnapp.example (fictional).
# Plan: Pro. Max 20 custom WAF rules, max 2 rate limiting rules (IP counting only).
#
# After this change: 12 custom rules (+1 temporary staging rule, see
# var.api_managed_waf_skip_paths) and 2 rate limiting rules, so 7 custom slots
# stay free for incidents. Each rule names the finding (F-n) in FINDINGS.md it
# addresses; FINDINGS.md "Rule changes" maps each of the 18 old rules to its fate.
# Order matters: a `skip` of the current ruleset stops evaluation of every rule
# below it, so the hard blocks come first and the "verified bots" skip after them.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "zone_id" {
  type        = string
  description = "Cloudflare zone id of learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

variable "account_id" {
  type        = string
  description = "Cloudflare account id that owns the zone (needed for account-level IP lists)"
  default     = "fedcba9876543210fedcba9876543210"
}

variable "office_cidrs" {
  type        = list(string)
  description = "Marketing office egress range (CONTEXT.md, traffic notes)"
  default     = ["192.0.2.0/28"]
}

variable "api_managed_waf_skip_paths" {
  type        = list(string)
  description = <<-EOT
    TEMPORARY, rollout only (ROLLOUT.md step 3). API paths that still skip the
    Cloudflare Managed Ruleset while we confirm, path by path, that the managed
    rules cause no false positives for the mobile apps. The old rule skipped ALL of
    /api/; /api/v1/search (the path under SQL injection, F-2) is never allowed here.
    Target value: [] (the staging rule then disappears).
  EOT
  default     = []

  validation {
    condition     = !contains(var.api_managed_waf_skip_paths, "/api/v1/search")
    error_message = "/api/v1/search is under active SQL injection (F-2) and must not skip the managed rules."
  }
}

variable "abusive_asns" {
  type        = list(number)
  description = "ASNs that ran credential stuffing and voucher enumeration (F-3, F-6). Applied ONLY to auth and voucher endpoints. Review every 30 days."
  default     = [64501, 64503]
}

locals {
  office_set = join(" ", var.office_cidrs)
  # Endpoints where a guessed or stolen secret has direct value to an attacker.
  sensitive_api = "(starts_with(http.request.uri.path, \"/api/v1/auth/\") or starts_with(http.request.uri.path, \"/api/v2/vouchers/\"))"
}

# Account-level IP list for short-lived indicators. Replaces three hard-coded
# "old IOC list" rules (old #10-#12). The list changes without touching the
# ruleset, and every entry carries its source and a review date.
resource "cloudflare_list" "blocked_ips" {
  account_id  = var.account_id
  name        = "learnapp_blocked_ips"
  kind        = "ip"
  description = "Short-lived IOC IPs. Each entry: finding, date added, review by. Remove after 30 days unless re-observed."

  item {
    value {
      ip = "198.51.100.210"
    }
    comment = "F-1 webshell operator (cache.php), added 2026-07-14, review 2026-08-13"
  }
  item {
    value {
      ip = "198.51.100.211"
    }
    comment = "F-1 webshell operator (cache.php), added 2026-07-14, review 2026-08-13"
  }
  item {
    value {
      ip = "203.0.113.200"
    }
    comment = "F-2 SQLi + Log4Shell scanner on /api/v1/search, added 2026-07-14, review 2026-08-13"
  }
  item {
    value {
      ip = "203.0.113.45"
    }
    comment = "F-4/F-5 wp-login + xmlrpc brute force, added 2026-07-14, review 2026-08-13"
  }
  item {
    value {
      ip = "203.0.113.46"
    }
    comment = "F-4/F-5 wp-login + xmlrpc brute force, added 2026-07-14, review 2026-08-13"
  }
  item {
    value {
      ip = "198.51.100.77"
    }
    comment = "F-6 voucher enumeration (python-httpx), added 2026-07-14, review 2026-08-13"
  }
}

resource "cloudflare_ruleset" "custom_waf" {
  zone_id     = var.zone_id
  name        = "learnapp custom WAF"
  description = "Custom firewall rules"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  # 1 (new) F-1: a PHP file under uploads/ is never legitimate; it is how the
  # cache.php webshell runs. Edge only: the origin must refuse it too (NETWORK.md).
  rules {
    description = "Block PHP execution in WordPress uploads [F-1]"
    expression  = "(starts_with(http.request.uri.path, \"/blog/wp-content/uploads/\") and http.request.uri.path contains \".php\")"
    action      = "block"
    logging {
      enabled = true
    }
    enabled = true
  }

  # 2 (merges old #7, #8, #15, #18) Known-bad paths: secrets files, wp-config
  # backups, the retired API v0, and PHP outside the blog. Same matches as before.
  rules {
    description = "Block known-bad paths: dotfiles, wp-config, API v0, PHP outside /blog/"
    expression  = "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\") or (http.request.uri.path contains \"wp-config\") or (starts_with(http.request.uri.path, \"/api/v0/\")) or (http.request.uri.path contains \".php\" and not starts_with(http.request.uri.path, \"/blog/\"))"
    action      = "block"
    enabled     = true
  }

  # 3 (old #3, re-enabled) F-5: xmlrpc.php system.multicall packs ~500 password
  # guesses into one request and bypasses every per-request control on wp-login.
  rules {
    description = "Block WordPress xmlrpc [F-5]"
    expression  = "(http.request.uri.path contains \"/xmlrpc.php\")"
    action      = "block"
    enabled     = true
  }

  # 4 (replaces old #10, #11, #12) Short-lived IOC IPs, managed as a list.
  rules {
    description = "Block IOC IP list (learnapp_blocked_ips)"
    expression  = "(ip.src in $learnapp_blocked_ips)"
    action      = "block"
    enabled     = true
  }

  # 5 (old #5, unchanged) Legal/compliance requirement rather than a security control.
  rules {
    description = "Block sanctioned countries"
    expression  = "(ip.src.country in {\"KP\" \"IR\" \"SY\" \"CU\"})"
    action      = "block"
    enabled     = true
  }

  # 6 (new) F-2: Log4Shell probes in the User-Agent and the query string. The
  # managed ruleset covers this too once the /api/ skip is gone; this rule
  # protects the API from day one, while the skip is removed path by path.
  rules {
    description = "Block JNDI lookup strings (Log4Shell) [F-2]"
    expression  = "(lower(http.user_agent) contains \"$${jndi:\") or (lower(http.request.uri.query) contains \"$${jndi:\") or (lower(http.request.uri.query) contains \"%24%7bjndi\")"
    action      = "block"
    enabled     = true
  }

  # 7 (replaces old #2, TEMPORARY) F-2: old #2 skipped the managed ruleset for all
  # of /api/, which let SQL injection reach the database. During rollout only the
  # paths in var.api_managed_waf_skip_paths still skip; the target is none.
  dynamic "rules" {
    for_each = length(var.api_managed_waf_skip_paths) > 0 ? [1] : []
    content {
      description = "TEMP rollout: skip managed WAF for listed API paths [F-2]"
      expression  = "(http.request.uri.path in {${join(" ", formatlist("\"%s\"", var.api_managed_waf_skip_paths))}})"
      action      = "skip"
      action_parameters {
        phases = ["http_request_firewall_managed"]
      }
      logging {
        enabled = true
      }
      enabled = true
    }
  }

  # 8 (old #9, moved down) Verified bots (search engines) skip the rules below.
  # It now sits after the hard blocks, so a verified bot is still blocked on
  # known-bad paths, IOC IPs and exploit strings.
  rules {
    description = "Allow verified bots past the rules below"
    expression  = "(cf.client.bot)"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # 9 (rewrites old #4) F-7: old #4 blocked every "okhttp/" User-Agent and so the
  # Android media downloader (85 legitimate 403s). Plain okhttp is now allowed on
  # the one endpoint the downloader uses (until app v6), and the tools seen
  # attacking us are added. UA matching is a speed bump, not a control.
  rules {
    description = "Block scripted clients (okhttp allowed on media download until app v6) [F-6, F-7]"
    expression  = "(starts_with(http.user_agent, \"okhttp/\") and http.request.uri.path ne \"/api/v1/media/download\") or (http.user_agent contains \"curl/\") or (http.user_agent contains \"Go-http-client\") or (http.user_agent contains \"python-httpx\") or (http.user_agent contains \"python-requests\") or (http.user_agent contains \"zgrab\")"
    action      = "block"
    enabled     = true
  }

  # 10 (new) F-3, F-6: the ASNs behind the credential stuffing (60 IPs, 5
  # countries, 900 failures, 4 successes) and the voucher enumeration. Scoped to
  # login and voucher endpoints only, so customers on those networks can still use
  # the app. Per-IP rate limiting cannot stop this (max 15 attempts per IP).
  rules {
    description = "Block abusive ASNs on auth and voucher endpoints [F-3, F-6]"
    expression  = "(${local.sensitive_api} and ip.src.asnum in {${join(" ", var.abusive_asns)}})"
    action      = "block"
    enabled     = true
  }

  # 11 (merges old #14, #16) Requests no legitimate client of ours sends.
  rules {
    description = "Block WebDAV methods and empty User-Agent"
    expression  = "(http.request.method in {\"PROPFIND\" \"MKCOL\" \"COPY\" \"MOVE\"}) or (http.user_agent eq \"\")"
    action      = "block"
    enabled     = true
  }

  # 12 (rewrites old #13, absorbs old #1) F-4: the old rule challenged only GET,
  # so all 260 password POSTs went through. Every method on wp-login and wp-admin
  # is now challenged outside the office. admin-ajax.php is excluded because public
  # blog pages call it. Target state is Cloudflare Access in front (NETWORK.md).
  rules {
    description = "Challenge WordPress login and admin outside office [F-4]"
    expression  = "((http.request.uri.path contains \"/wp-login.php\") or (starts_with(http.request.uri.path, \"/blog/wp-admin\") and not http.request.uri.path contains \"/admin-ajax.php\")) and not ip.src in {${local.office_set}}"
    action      = "managed_challenge"
    enabled     = true
  }
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id     = var.zone_id
  name        = "learnapp rate limits"
  description = "Rate limiting rules"
  kind        = "zone"
  phase       = "http_ratelimit"

  # F-8: the old limit (30/60s) blocked a school NAT (203.0.113.150: 44 logins in
  # one minute at 07:00 UTC, during class hours) and did nothing against the
  # distributed stuffing (max 15 per IP). 100/60s gives a 40+ student school about
  # 2x headroom over the observed peak. Per-account limits in the app do the real work (F-3).
  rules {
    description = "Login rate limit (per IP, school-NAT safe) [F-8]"
    expression  = "(starts_with(http.request.uri.path, \"/api/v1/auth/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 100
      mitigation_timeout  = 600
    }
    enabled = true
  }

  # F-6: the voucher endpoint had no rate limit. One IP checked 640 codes in the
  # 7-day sample and got 130 "valid" answers. 20 per minute is far above a person
  # typing codes. It only slows a single-IP enumerator; the fix is in the app (F-6).
  rules {
    description = "Voucher check rate limit (per IP) [F-6]"
    expression  = "(starts_with(http.request.uri.path, \"/api/v2/vouchers/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 20
      mitigation_timeout  = 600
    }
    enabled = true
  }
}
