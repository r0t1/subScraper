"""
Custom checks layered on top of subScraper's core pipeline.

Kept in its own file, separate from main.py, specifically so that `git pull`
from upstream (The-XSS-Rat/subScraper) never conflicts with this code. main.py
only needs a handful of connection points (see the README section of this
fork, or FORK_NOTES.md) to call into here.

Add new custom checks to this file the same way: a `run_<name>_scan()`
function that takes (domain, config, job_domain), writes its result into the
target's state under its own key, and returns that result dict.
"""
import re
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# DNS helpers (adapted from the standalone mailsec_check.py script)
# ---------------------------------------------------------------------------

def _dig(name: str, rtype: str, timeout: int = 12, retries: int = 4, backoff: bool = True) -> List[str]:
    """Runs `dig +short <name> <rtype>`, retrying once on timeout/error before
    giving up. A plain 8s single-shot call was mistaking a busy moment (e.g.
    httpx and nuclei hammering the network concurrently) for "no such record",
    which produced false MX/SPF/DMARC/DKIM failures."""
    for attempt in range(retries + 1):
        try:
            p = subprocess.run(
                ["dig", "@1.1.1.1", "+short", name, rtype],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if p.returncode != 0 or not (p.stdout or "").strip():
                # Fall back to the container's own resolver if the direct query
                # to the public resolver didn't come back clean (e.g. outbound
                # UDP/53 blocked in this environment).
                p = subprocess.run(
                    ["dig", "+short", name, rtype],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
            if p.returncode != 0:
                with open("/app/recon_data/dig_debug.log", "a") as dbg:
                    dbg.write(f"{__import__('datetime').datetime.now()} RC!=0 name={name} rtype={rtype} attempt={attempt} rc={p.returncode} stderr={p.stderr!r}\n")
                continue
            out = (p.stdout or "").strip()
            if not out:
                with open("/app/recon_data/dig_debug.log", "a") as dbg:
                    dbg.write(f"{__import__('datetime').datetime.now()} EMPTY-RETRYING name={name!r} rtype={rtype!r} attempt={attempt} rc={p.returncode}\n")
                if attempt < retries and backoff:
                    __import__("time").sleep(0.5 * (attempt + 1))
                continue
            return [line.strip() for line in out.splitlines() if line.strip()]
        except Exception as e:
            with open("/app/recon_data/dig_debug.log", "a") as dbg:
                dbg.write(f"{__import__('datetime').datetime.now()} EXC name={name} rtype={rtype} attempt={attempt} type={type(e).__name__} msg={e!r}\n")
            continue
    return []


def _get_txt(name: str) -> List[str]:
    cleaned = []
    for t in _dig(name, "TXT"):
        if t.startswith('"') and t.endswith('"'):
            t = t[1:-1]
        cleaned.append(t)
    return cleaned


def _check_spf(domain: str) -> Tuple[str, str]:
    txts = _get_txt(domain)
    spfs = [t for t in txts if re.search(r"(?i)\bv=spf1\b", t)]
    if not spfs:
        return "fail", "No SPF record found."
    if len(spfs) > 1:
        return "warn", f"Multiple SPF records found ({len(spfs)})."
    spf = spfs[0]
    if re.search(r"(?i)\+all\b", spf):
        return "fail", f"SPF allows all (+all). SPF: {spf}"
    if re.search(r"(?i)~all\b", spf):
        return "warn", f"SPF is softfail (~all). SPF: {spf}"
    if re.search(r"(?i)-all\b", spf):
        return "ok", f"SPF looks strict (-all). SPF: {spf}"
    return "ok", f"SPF present. SPF: {spf}"


def _parse_dmarc(txt: str) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    for part in [p.strip() for p in txt.split(";") if p.strip()]:
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def _check_dmarc(domain: str) -> Tuple[str, str]:
    txts = _get_txt(f"_dmarc.{domain}")
    dmarcs = [t for t in txts if re.search(r"(?i)\bv=DMARC1\b", t)]
    if not dmarcs:
        return "fail", "No DMARC record found."
    d = dmarcs[0]
    tags = _parse_dmarc(d)
    p = tags.get("p", "").lower()
    if p == "reject":
        return "ok", f"DMARC strong (p=reject). DMARC: {d}"
    if p == "quarantine":
        return "ok", f"DMARC enforced (p=quarantine). DMARC: {d}"
    if p == "none":
        return "warn", f"DMARC monitoring only (p=none). DMARC: {d}"
    return "warn", f"DMARC policy unclear. DMARC: {d}"


def _get_dmarc_tags(domain: str) -> Optional[Dict[str, str]]:
    """Returns the parsed tags of domain's own _dmarc.<domain> TXT record, or
    None if it doesn't have one of its own. Used to work out what a
    subdomain inherits: per RFC 7489, a domain's 'sp=' tag (or 'p=' if 'sp='
    is absent) applies to any subdomain that has no DMARC record of its
    own - unlike MX/SPF/DKIM, which are never inherited at all."""
    txts = _get_txt(f"_dmarc.{domain}")
    dmarcs = [t for t in txts if re.search(r"(?i)\bv=DMARC1\b", t)]
    if not dmarcs:
        return None
    return _parse_dmarc(dmarcs[0])


def _effective_subdomain_dmarc(host: str, parent_tags: Optional[Dict[str, str]]) -> Tuple[str, str]:
    """DMARC check for a subdomain, accounting for inheritance of the parent
    domain's 'sp=' (or 'p=' when 'sp=' is absent) when the subdomain has no
    DMARC record of its own."""
    status, message = _check_dmarc(host)
    if status != "fail" or not parent_tags:
        # Either the host has its own DMARC record, or we don't know the
        # parent's policy (e.g. the parent itself has no DMARC record).
        return status, message
    sp = parent_tags.get("sp", "").strip()
    p = parent_tags.get("p", "").strip()
    effective = (sp or p).lower()
    if not effective:
        return status, message
    tag_used = "sp" if sp else "p"
    if effective == "reject":
        return "ok", f"No DMARC record of its own, but inherits the parent domain's {tag_used}={effective} policy (strong)."
    if effective == "quarantine":
        return "ok", f"No DMARC record of its own, but inherits the parent domain's {tag_used}={effective} policy (enforced)."
    if effective == "none":
        return "warn", f"No DMARC record of its own; inherits the parent domain's {tag_used}={effective} policy (monitoring only)."
    return "warn", f"No DMARC record of its own; inherited policy unclear ({tag_used}={effective})."


def _check_dkim(domain: str, selectors: Optional[List[str]] = None) -> Tuple[str, str]:
    if selectors is None:
        selectors = ["default", "selector1", "selector2", "google", "s1", "s2", "dkim"]
    for sel in selectors:
        for t in _get_txt(f"{sel}._domainkey.{domain}"):
            if re.search(r"(?i)\bv=DKIM1\b", t):
                return "ok", f"DKIM found at {sel}._domainkey.{domain}"
    return "warn", "No DKIM TXT found for common selectors (real selector unknown)."


# ---------------------------------------------------------------------------
# Entry point called from main.py's pipeline
# ---------------------------------------------------------------------------

def run_mailsec_scan(domain: str, config: Optional[Dict[str, Any]] = None,
                      job_domain: Optional[str] = None) -> Dict[str, Any]:
    """Check SPF / DMARC / DKIM / MX hygiene for a domain's mail setup.

    Mail security is a property of the root domain, not of individual
    subdomains, so (unlike cors/takeover) this runs once per target and
    stores its result directly under tgt['mailsec'] rather than per-host.
    """
    import main as m  # deferred import: avoids a circular import at module load

    mx = _dig(domain, "MX")
    if not mx and job_domain:
        m.job_log_append(
            job_domain,
            f"Mail security: no MX records found for {domain} after retries. "
            f"If that looks wrong, re-check manually: dig +short {domain} MX",
            "mailsec",
        )

    result: Dict[str, Any] = {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "mx": {
            "status": "ok" if mx else "fail",
            "records": mx,
            "message": ", ".join(mx) if mx else "No MX records found.",
        },
    }

    if mx:
        for key, fn in (("spf", _check_spf), ("dmarc", _check_dmarc), ("dkim", _check_dkim)):
            status, msg = fn(domain)
            result[key] = {"status": status, "message": msg}
        dmarc_tags = _get_dmarc_tags(domain)
        if dmarc_tags:
            sp = dmarc_tags.get("sp", "").strip()
            p = dmarc_tags.get("p", "").strip()
            result["dmarc"]["sp"] = sp or None
            if sp and sp.lower() != p.lower():
                result["dmarc"]["message"] += (
                    f" Subdomain policy (sp={sp}) differs from the domain's own policy (p={p})."
                )
    else:
        # No mail is sent from this domain at all; SPF/DMARC/DKIM don't apply.
        for key in ("spf", "dmarc", "dkim"):
            result[key] = {"status": "skipped", "message": "Skipped: no MX records (domain does not receive mail)."}

    statuses = [result[k]["status"] for k in ("mx", "spf", "dmarc", "dkim")]
    result["summary"] = {
        "fail": statuses.count("fail"),
        "warn": statuses.count("warn"),
        "ok": statuses.count("ok"),
    }

    state = m.load_state(domain)
    tgt = m.ensure_target_state(state, domain)
    tgt["mailsec"] = result
    m.save_state(state)

    if job_domain:
        m.job_log_append(
            job_domain,
            f"Mail security: MX={result['mx']['status']} SPF={result['spf']['status']} "
            f"DMARC={result['dmarc']['status']} DKIM={result['dkim']['status']}",
            "mailsec",
        )
    return result


def summarize_mailsec(mailsec):
    """Compact mail-security view for the Overview/API payloads."""
    if not isinstance(mailsec, dict):
        return None
    return {
        "scanned_at": mailsec.get("scanned_at"),
        "mx": mailsec.get("mx", {}),
        "spf": mailsec.get("spf", {}),
        "dmarc": mailsec.get("dmarc", {}),
        "dkim": mailsec.get("dkim", {}),
        "summary": mailsec.get("summary", {}),
    }


def summarize_mailsec_subdomains(mailsec_subdomains):
    """Compact view of the per-subdomain mail-security results for the
    Overview/API payloads. 'results' only ever holds hosts that already have
    their own MX record (see run_subdomain_mailsec_scan), so it stays small
    enough to pass through as-is rather than truncating like summarize_cors."""
    if not isinstance(mailsec_subdomains, dict):
        return None
    return {
        "scanned_at": mailsec_subdomains.get("scanned_at"),
        "truncated": mailsec_subdomains.get("truncated", False),
        "summary": mailsec_subdomains.get("summary", {}),
        "results": mailsec_subdomains.get("results", {}),
    }



# ---------------------------------------------------------------------------
# Subdomain-level mail security: MX/SPF/DMARC are NOT inherited from the
# parent domain (only DMARC's "sp=" tag carries any inheritance, and only for
# subdomains without their own _dmarc record). A subdomain that publishes its
# own MX but has no SPF/DKIM of its own can be spoofed even when the root
# domain is fully protected.
# ---------------------------------------------------------------------------

def run_subdomain_mailsec_scan(domain: str, config: Optional[Dict[str, Any]] = None,
                                job_domain: Optional[str] = None, max_hosts: int = 50) -> Dict[str, Any]:
    """For each discovered subdomain that publishes its own MX records, run the
    same SPF/DMARC/DKIM hygiene check used for the root domain. Stores a
    per-host result under tgt['subdomains'][host]['mailsec'] (same pattern as
    the CORS/takeover scans) plus an aggregate summary under
    tgt['mailsec_subdomains']."""
    import main as m  # deferred import: avoids a circular import at module load

    state = m.load_state(domain)
    tgt = m.ensure_target_state(state, domain)
    submap = tgt.get("subdomains", {})

    candidates = sorted(submap.keys())[:max_hosts]
    truncated = len(submap) > max_hosts

    # Needed to work out what a subdomain with no DMARC record of its own
    # inherits from the parent (RFC 7489: sp=, falling back to p=).
    parent_dmarc_tags = _get_dmarc_tags(domain)

    if job_domain:
        m.job_log_append(
            job_domain,
            f"Mail security: checking {len(candidates)} subdomain(s) for their own MX records.",
            "mailsec",
        )

    results: Dict[str, Any] = {}
    hosts_with_mx = 0
    for host in candidates:
        # Most subdomains legitimately have no MX of their own - a single fast
        # lookup (no retry/backoff) is enough here; the slow full-retry path is
        # reserved for the root domain and for the SPF/DMARC/DKIM checks below,
        # which only run for the much smaller set of subdomains confirmed to
        # actually receive mail.
        mx = _dig(host, "MX", retries=0, backoff=False)
        if not mx:
            continue
        hosts_with_mx += 1
        spf_status, spf_message = _check_spf(host)
        dmarc_status, dmarc_message = _effective_subdomain_dmarc(host, parent_dmarc_tags)
        dkim_status, dkim_message = _check_dkim(host)
        results[host] = {
            "mx": {"status": "ok", "records": mx, "message": ", ".join(mx)},
            "spf": {"status": spf_status, "message": spf_message},
            "dmarc": {"status": dmarc_status, "message": dmarc_message},
            "dkim": {"status": dkim_status, "message": dkim_message},
        }

    hosts_with_issues = sum(
        1 for r in results.values()
        if r["spf"]["status"] == "fail" or r["dmarc"]["status"] == "fail"
    )

    subdomain_mailsec = {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "truncated": truncated,
        "results": results,
        "summary": {
            "hosts_checked": len(candidates),
            "hosts_with_mx": hosts_with_mx,
            "hosts_with_issues": hosts_with_issues,
        },
    }

    state = m.load_state(domain)
    tgt = m.ensure_target_state(state, domain)
    tgt["mailsec_subdomains"] = subdomain_mailsec
    submap = tgt.get("subdomains", {})
    for host, entry in submap.items():
        if not isinstance(entry, dict):
            continue
        r = results.get(host)
        if r:
            entry["mailsec"] = r
        elif "mailsec" in entry:
            entry.pop("mailsec", None)
    m.save_state(state)

    return subdomain_mailsec
