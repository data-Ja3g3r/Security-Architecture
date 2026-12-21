#!/usr/bin/env python3
"""Replay the 7-day request sample against a Python model of the NEW custom rules
and rate limits in zone.tf, and report what each attack pattern and each class of
legitimate traffic would get.

Usage:  python3 replay_rules.py path/to/http-requests.jsonl [--no-ioc]

--no-ioc drops rule 4 (the IP list) to show that the structural rules stop the
patterns on their own; IP indicators go stale within days.

This is a model, not Cloudflare: expressions are re-implemented by hand, the
managed ruleset is approximated by "did the managed ruleset already act on the
same payload elsewhere", and rate limits are evaluated per IP per 60 s window
(the sample has no colo field). It answers one question before rollout: does the
new rule set stop the High/Medium patterns without touching known-good traffic?
"""
import collections
import json
import sys
from datetime import datetime
from ipaddress import ip_address, ip_network

OFFICE = [ip_network("192.0.2.0/28")]
IOC_IPS = {"198.51.100.210", "198.51.100.211", "203.0.113.200",
           "203.0.113.45", "203.0.113.46", "198.51.100.77"}
ABUSIVE_ASNS = {64501, 64503}
USE_IOC = "--no-ioc" not in sys.argv
SCRIPTED = ("curl/", "Go-http-client", "python-httpx", "python-requests", "zgrab")


def in_office(ip):
    return any(ip_address(ip) in n for n in OFFICE)


def custom_rules(r):
    """Return (action, rule) for the first terminating custom rule, or None."""
    p, ua, q = r["path"], r["userAgent"], r["query"].lower()
    if p.startswith("/blog/wp-content/uploads/") and ".php" in p:
        return "block", "1 php-in-uploads"
    if ("/.env" in p or "/.git" in p or "wp-config" in p or p.startswith("/api/v0/")
            or (".php" in p and not p.startswith("/blog/"))):
        return "block", "2 known-bad-paths"
    if "/xmlrpc.php" in p:
        return "block", "3 xmlrpc"
    if USE_IOC and r["clientIP"] in IOC_IPS:
        return "block", "4 ioc-list"
    if r["clientCountry"] in {"KP", "IR", "SY", "CU"}:
        return "block", "5 sanctioned"
    if "${jndi:" in ua.lower() or "${jndi:" in q or "%24%7bjndi" in q:
        return "block", "6 jndi"
    # 7: staging skip is empty in the target state; 8: verified bots (none in sample)
    if (ua.startswith("okhttp/") and p != "/api/v1/media/download") or any(s in ua for s in SCRIPTED):
        return "block", "9 scripted"
    sensitive = p.startswith("/api/v1/auth/") or p.startswith("/api/v2/vouchers/")
    if sensitive and r["clientASN"] in ABUSIVE_ASNS:
        return "block", "10 abusive-asn"
    if r["method"] in {"PROPFIND", "MKCOL", "COPY", "MOVE"} or ua == "":
        return "block", "11 webdav-empty-ua"
    if (("/wp-login.php" in p or (p.startswith("/blog/wp-admin") and "/admin-ajax.php" not in p))
            and not in_office(r["clientIP"])):
        return "managed_challenge", "12 wp-login-challenge"
    return None


def classify(r):
    """Label each request with the pattern from FINDINGS.md (or a legit class)."""
    p, ua, note = r["path"], r["userAgent"], r["responseNote"]
    if "cache.php" in p:
        return "F-1 webshell"
    if r["clientIP"] == "203.0.113.200":
        return "F-2 sqli/log4shell"
    if p == "/api/v1/auth/login" and r["clientASN"] == 64501:
        return "F-3 credential stuffing"
    if p == "/blog/wp-login.php" and r["method"] == "POST":
        return "F-4 wp-login brute force"
    if p == "/blog/xmlrpc.php":
        return "F-5 xmlrpc multicall"
    if p.startswith("/api/v2/vouchers/"):
        return "F-6 voucher enumeration"
    if "zgrab" in ua:
        return "F-9 scanners"
    if p == "/blog/wp-login.php":
        return "F-4 wp-login brute force (GET)"
    if ua.startswith("okhttp/") and p == "/api/v1/media/download":
        return "LEGIT android media downloader"
    if ua.startswith("LearnApp/"):
        return "LEGIT mobile app"
    if r["host"] == "www.learnapp.example":
        return "LEGIT blog reader"
    return "other: " + note


def main(path):
    rows = [json.loads(line) for line in open(path, encoding="utf-8")]
    rows.sort(key=lambda r: r["ts"])
    # Per-IP 60 s fixed windows, as a stand-in for Cloudflare's counting.
    limits = [("/api/v1/auth/", 100), ("/api/v2/vouchers/", 20)]
    windows = collections.Counter()
    out = collections.defaultdict(collections.Counter)
    for r in rows:
        verdict = custom_rules(r)
        if verdict is None:
            minute = datetime.fromisoformat(r["ts"].replace("Z", "+00:00")).replace(second=0)
            for prefix, limit in limits:
                if r["path"].startswith(prefix):
                    windows[(prefix, r["clientIP"], minute)] += 1
                    if windows[(prefix, r["clientIP"], minute)] > limit:
                        verdict = ("rate_limit", prefix)
        if verdict is None and r["securityRule"] == "Cloudflare Managed Ruleset":
            verdict = ("block", "managed ruleset")
        out[classify(r)][verdict[0] if verdict else "allow"] += 1
    width = max(len(k) for k in out)
    for label in sorted(out):
        print(f"{label:<{width}}  " + "  ".join(f"{k}={v}" for k, v in sorted(out[label].items())))


if __name__ == "__main__":
    main(sys.argv[1])
