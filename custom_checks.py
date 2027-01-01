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
import base64
import html
import json
import re
import subprocess
import threading
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin
from urllib.request import Request, urlopen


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


# ---------------------------------------------------------------------------
# Domain portfolio (WHOIS): on-demand check of a user-supplied list of
# related domains (other TLDs/ccTLDs, lookalikes, etc. the same company
# owns), surfacing registration/expiry dates and registrant contact info.
# Independent of the main recon pipeline - triggered from a target's report
# page, not run automatically.
# ---------------------------------------------------------------------------

def _clean_domain_candidate(raw: str) -> str:
    d = raw.strip().strip(",").lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0]
    d = d.strip(".")
    return d


def _run_whois(domain: str, timeout: int = 20, retries: int = 2) -> str:
    """Runs the system `whois` command and returns its raw text output, or an
    empty string on failure/timeout (e.g. the `whois` binary isn't
    installed, or the TLD's whois server didn't answer).

    Retries with a short backoff on an empty/failed response. Some ccTLD
    whois servers (observed with .pt's whois.dns.pt) occasionally return
    nothing or time out when several lookups run concurrently (this scan
    fires up to 8 domains in parallel), even though a lone retry right
    after succeeds - so a single empty result isn't treated as final."""
    last_err = ""
    for attempt in range(retries + 1):
        try:
            p = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=timeout)
            if p.stdout and p.stdout.strip():
                return p.stdout
            last_err = (p.stderr or "").strip()
        except Exception as exc:
            last_err = str(exc)
        if attempt < retries:
            time.sleep(2 + attempt * 3)
    if last_err:
        log_fn = globals().get("_whois_debug_log")
        if callable(log_fn):
            log_fn(f"whois {domain}: no usable response after {retries + 1} attempt(s): {last_err}")
    return ""


# Different registries/registrars label the same fields very differently.
# Each list is tried in order; the first pattern that matches (and whose
# value isn't a privacy-redaction placeholder) wins.
_WHOIS_FIELD_PATTERNS: Dict[str, List[str]] = {
    "creation_date": [
        r"^\s*Creation Date:\s*(.+)$",
        r"^\s*Domain Registration Date:\s*(.+)$",
        r"^\s*Registered on:\s*(.+)$",
        r"^\s*Registration Time:\s*(.+)$",
        r"^\s*Domain Create Date:\s*(.+)$",
        r"^\s*created-date:\s*(.+)$",
        r"^\s*created:\s*(.+)$",
        r"^\s*\[Registered Date\]\s*(.+)$",
    ],
    "expiry_date": [
        r"^\s*Registry Expiry Date:\s*(.+)$",
        r"^\s*Registrar Registration Expiration Date:\s*(.+)$",
        r"^\s*Domain Expiration Date:\s*(.+)$",
        r"^\s*Expiration Date:\s*(.+)$",
        r"^\s*Expiry [Dd]ate:\s*(.+)$",
        r"^\s*paid-till:\s*(.+)$",
        r"^\s*Renewal [Dd]ate:\s*(.+)$",
        r"^\s*\[Expires on\]\s*(.+)$",
    ],
    "registrant_name": [
        r"^\s*Registrant Name:\s*(.+)$",
        r"^\s*Registrant Organization:\s*(.+)$",
        r"^\s*Registrant Contact Organisation:\s*(.+)$",
        r"^\s*Holder [Nn]ame:\s*(.+)$",
        r"^\s*Owner Name:\s*(.+)$",
        r"^\s*Registrant:\s*(.+)$",
        r"^\s*org:\s*(.+)$",
    ],
    "registrant_email": [
        r"^\s*Registrant Email:\s*(.+)$",
        r"^\s*Registrant Contact Email:\s*(.+)$",
        r"^\s*Admin Email:\s*(.+)$",
        r"^\s*Tech Email:\s*(.+)$",
        r"^\s*e-mail:\s*(.+)$",
    ],
}

_WHOIS_REDACTED_RE = re.compile(
    r"(?i)redacted|not disclosed|data protect(ed|ion)|privacy|withheld|gdpr|not available|"
    r"query the (whois|rdds)|registration private|domains by proxy|whoisguard|identity protect"
)

# A genuine email address, not a privacy-proxy "contact the owner" web form
# (several registrars, e.g. GoDaddy, put a plain https:// link in the
# Registrant Email field instead of a redaction placeholder).
_EMAIL_SHAPE_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

_WHOIS_UNREGISTERED_RE = re.compile(
    r"(?i)no match|not found|no data found|domain not found|status:\s*free|no object found|"
    r"no entries found|is available for registration"
)

# Tried in order; the first one that parses wins. Covers the ISO/RFC3339
# variants most gTLD registries use plus the handful of other formats seen
# in the wild (ccTLDs, JPRS, European registries, etc.).
_WHOIS_DATE_FORMATS = [
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%d-%b-%Y",
    "%d-%b-%Y %H:%M:%S %Z",
    "%d.%m.%Y",
    "%Y.%m.%d",
    "%Y/%m/%d",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y",
    "%Y%m%d",
]


def _extract_whois_field(raw: str, patterns: List[str], validate_email: bool = False) -> Optional[str]:
    for pat in patterns:
        m = re.search(pat, raw, re.IGNORECASE | re.MULTILINE)
        if not m:
            continue
        val = re.sub(r"\s+", " ", m.group(1).strip())
        if not val or _WHOIS_REDACTED_RE.search(val):
            continue
        if validate_email and not _EMAIL_SHAPE_RE.match(val):
            # Not actually an email address (e.g. a "contact the owner" web
            # form URL some registrars put in this field) - treat it the
            # same as a redacted/withheld value.
            continue
        return val
    return None


def _parse_whois_date(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    cleaned = re.sub(r"\s*\([^)]*\)\s*$", "", raw.strip()).strip()
    for fmt in _WHOIS_DATE_FORMATS:
        try:
            return datetime.strptime(cleaned, fmt).date().isoformat()
        except ValueError:
            continue
    # Last resort: pull the first yyyy-mm-dd-shaped token out of the string,
    # in case it's wrapped in text our format list doesn't cover verbatim.
    m = re.search(r"(\d{4})[-/.](\d{2})[-/.](\d{2})", cleaned)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3))).date().isoformat()
        except ValueError:
            return None
    return None


def _whois_lookup(domain: str) -> Dict[str, Any]:
    """Looks up and parses WHOIS for a single domain. Never raises - any
    failure is reported back in the 'error' field so one bad domain can't
    take down the whole portfolio check."""
    raw = _run_whois(domain)
    if not raw.strip():
        return {
            "status": "unknown",
            "creation_date": None,
            "expiry_date": None,
            "registrant_name": None,
            "registrant_email": None,
            "error": "No WHOIS response (whois not installed, TLD's server unreachable, or rate-limited).",
        }
    if _WHOIS_UNREGISTERED_RE.search(raw):
        return {
            "status": "unregistered",
            "creation_date": None,
            "expiry_date": None,
            "registrant_name": None,
            "registrant_email": None,
            "error": "Domain does not appear to be registered.",
        }

    creation_date = _parse_whois_date(_extract_whois_field(raw, _WHOIS_FIELD_PATTERNS["creation_date"]))
    expiry_date = _parse_whois_date(_extract_whois_field(raw, _WHOIS_FIELD_PATTERNS["expiry_date"]))
    registrant_name = _extract_whois_field(raw, _WHOIS_FIELD_PATTERNS["registrant_name"])
    registrant_email = _extract_whois_field(raw, _WHOIS_FIELD_PATTERNS["registrant_email"], validate_email=True)

    status = "unknown"
    if expiry_date:
        try:
            days_left = (datetime.strptime(expiry_date, "%Y-%m-%d").date() - datetime.now(timezone.utc).date()).days
            if days_left < 0:
                status = "expired"
            elif days_left <= 183:  # ~6 months
                status = "warning"
            else:
                status = "ok"
        except ValueError:
            status = "unknown"

    return {
        "status": status,
        "creation_date": creation_date,
        "expiry_date": expiry_date,
        "registrant_name": registrant_name,
        "registrant_email": registrant_email,
        "error": None,
    }


def run_whois_portfolio_scan(domain: str, domains_text: str, config: Optional[Dict[str, Any]] = None,
                              job_domain: Optional[str] = None, max_domains: int = 100) -> Dict[str, Any]:
    """Runs a WHOIS lookup for every domain in a user-pasted list (one per
    line or comma-separated) and stores the result on the target's own
    state, keyed by that domain's report page rather than globally."""
    import main as m  # deferred import: avoids a circular import at module load
    from concurrent.futures import ThreadPoolExecutor, as_completed

    seen = set()
    candidates: List[str] = []
    for raw in re.split(r"[\s,]+", (domains_text or "").strip()):
        d = _clean_domain_candidate(raw)
        if not d or d in seen:
            continue
        seen.add(d)
        candidates.append(d)
    candidates = candidates[:max_domains]

    results: Dict[str, Any] = {}
    if candidates:
        # WHOIS is a network round trip per registry and can be slow; a small
        # thread pool keeps a few dozen domains from taking minutes serially.
        with ThreadPoolExecutor(max_workers=8) as executor:
            future_map = {executor.submit(_whois_lookup, d): d for d in candidates}
            for future in as_completed(future_map):
                d = future_map[future]
                try:
                    results[d] = future.result()
                except Exception as exc:
                    results[d] = {
                        "status": "unknown", "creation_date": None, "expiry_date": None,
                        "registrant_name": None, "registrant_email": None,
                        "error": f"Lookup failed: {exc}",
                    }

    portfolio = {
        "domains_input": domains_text or "",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "results": results,
    }

    state = m.load_state(domain)
    tgt = m.ensure_target_state(state, domain)
    tgt["whois_portfolio"] = portfolio
    m.save_state(state)

    if job_domain:
        expired = sum(1 for r in results.values() if r["status"] == "expired")
        warning = sum(1 for r in results.values() if r["status"] == "warning")
        m.job_log_append(
            job_domain,
            f"WHOIS portfolio: checked {len(results)} domain(s) - {expired} expired, {warning} expiring within 6 months.",
            "whois_portfolio",
        )
    return portfolio


# ---------------------------------------------------------------------------
# Custom Tools page: ViewDNS.info OSINT lookups (Reverse IP, Reverse Whois,
# IP History, Subdomain Discovery). Standalone - not tied to any target or
# pipeline run, so these don't follow the run_<name>_scan(domain, config,
# job_domain) convention the rest of this file uses. Each is a single
# synchronous API call; main.py runs them in a background thread and stores
# the result in its own small 'custom_tool_results' table (see
# get_custom_tool_result()/save_custom_tool_result() in main.py).
# ---------------------------------------------------------------------------

_VIEWDNS_BASE = "https://api.viewdns.info"


def _viewdns_get(endpoint: str, params: Dict[str, str], api_key: str, timeout: int = 25) -> Dict[str, Any]:
    """Calls a ViewDNS.info API endpoint and returns the parsed JSON
    'response' object. Raises ValueError with a human-readable message on
    any failure (missing key, HTTP error, rate limit, bad/odd response) so
    callers can surface it directly to the UI without a traceback."""
    if not api_key:
        raise ValueError("No ViewDNS.info API key configured (Custom Tools needs one - see Settings).")

    query = dict(params)
    query["apikey"] = api_key
    query["output"] = "json"
    url = f"{_VIEWDNS_BASE}/{endpoint}/?{urlencode(query)}"
    req = Request(url, headers={"User-Agent": "ReconCommandCenter/1.0"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace").strip()
        except Exception:
            body = ""
        if exc.code == 429:
            detail = f" {body}" if body else " (no further detail in the response body)"
            raise ValueError(
                f"ViewDNS.info rate-limited this request (HTTP 429).{detail} "
                "This usually means the free/trial quota for this API key has been used up, "
                "or too many requests were sent in a short time - wait a bit and try again, "
                "or check your plan at viewdns.info/api/pricing."
            ) from exc
        detail = f": {body}" if body else "."
        raise ValueError(f"ViewDNS.info returned HTTP {exc.code}{detail}") from exc
    except URLError as exc:
        raise ValueError(f"Could not reach ViewDNS.info: {exc.reason}.") from exc
    except Exception as exc:
        raise ValueError(f"ViewDNS.info request failed: {exc}.") from exc

    stripped = raw.strip()
    if not stripped:
        raise ValueError("ViewDNS.info returned an empty response.")
    if "query limit reached" in stripped.lower():
        raise ValueError("ViewDNS.info query limit reached for this API key.")
    if "invalid api key" in stripped.lower():
        raise ValueError("ViewDNS.info rejected the API key (check Settings).")

    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ValueError(f"ViewDNS.info returned an unexpected (non-JSON) response: {stripped[:200]!r}") from exc

    response = parsed.get("response") if isinstance(parsed, dict) else None
    if not isinstance(response, dict):
        raise ValueError(f"ViewDNS.info returned an unexpected response shape: {stripped[:200]!r}")
    if response.get("error"):
        raise ValueError(str(response["error"]))
    return response


def run_viewdns_reverse_ip(host: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Finds all domains known to be hosted on the same server/IP as `host`
    (a domain name or an IP address), via ViewDNS.info's Reverse IP Lookup
    API. Useful for spotting phishing sites or other assets on shared
    hosting."""
    import main as m  # deferred import: avoids a circular import at module load
    cfg = config if config is not None else m.get_config()
    api_key = (cfg.get("viewdns_api_key") or "").strip()
    host = (host or "").strip()
    result: Dict[str, Any] = {"input": host, "domain_count": None, "domains": [], "error": None}
    if not host:
        result["error"] = "A host (domain or IP) is required."
        return result
    try:
        resp = _viewdns_get("reverseip", {"host": host}, api_key)
        result["domain_count"] = resp.get("domain_count")
        result["domains"] = resp.get("domains") or []
    except ValueError as exc:
        result["error"] = str(exc)
    return result


def run_viewdns_reverse_whois(query: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Finds domains registered by the same individual/organisation, via
    ViewDNS.info's Reverse Whois Lookup API. Searches by registrant name,
    email address, domain name or company name."""
    import main as m
    cfg = config if config is not None else m.get_config()
    api_key = (cfg.get("viewdns_api_key") or "").strip()
    query = (query or "").strip()
    result: Dict[str, Any] = {"input": query, "result_count": None, "matches": [], "error": None}
    if not query:
        result["error"] = "A name, email address, domain or company to search for is required."
        return result
    try:
        resp = _viewdns_get("reversewhois", {"q": query}, api_key)
        result["result_count"] = resp.get("result_count")
        result["matches"] = resp.get("matches") or []
    except ValueError as exc:
        result["error"] = str(exc)
    return result


def run_viewdns_ip_history(domain: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Shows the historical IP addresses a domain has resolved to over time,
    via ViewDNS.info's IP History API. Useful for spotting a past origin IP
    behind a CDN/WAF, or hosting-provider changes over time."""
    import main as m
    cfg = config if config is not None else m.get_config()
    api_key = (cfg.get("viewdns_api_key") or "").strip()
    domain = (domain or "").strip().lower()
    result: Dict[str, Any] = {"input": domain, "records": [], "error": None}
    if not domain:
        result["error"] = "A domain is required."
        return result
    try:
        resp = _viewdns_get("iphistory", {"domain": domain}, api_key)
        result["records"] = resp.get("records") or []
    except ValueError as exc:
        result["error"] = str(exc)
    return result


def run_viewdns_subdomains(domain: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Finds subdomains known to ViewDNS.info for a domain, via its
    Subdomain Discovery API. Kept entirely separate from this app's own
    subdomain enumeration (amass/subfinder/etc.) and its per-subdomain
    state (comments, 'interesting' flag, mailsec, ...) - purely a read-only
    reference list for the Custom Tools page, not merged into any
    target's tgt['subdomains']."""
    import main as m
    cfg = config if config is not None else m.get_config()
    api_key = (cfg.get("viewdns_api_key") or "").strip()
    domain = (domain or "").strip().lower()
    result: Dict[str, Any] = {"input": domain, "subdomain_count": None, "subdomains": [], "error": None}
    if not domain:
        result["error"] = "A domain is required."
        return result
    try:
        resp = _viewdns_get("subdomains", {"domain": domain}, api_key)
        result["subdomain_count"] = resp.get("subdomain_count")
        result["subdomains"] = resp.get("subdomains") or []
    except ValueError as exc:
        result["error"] = str(exc)
    return result


# ---------------------------------------------------------------------------
# Custom Tools page: VirusTotal domain reputation check. Standalone - not
# tied to any target, like the ViewDNS.info helpers above. Ported from a
# standalone script the user already had (checks the domain object, its
# subdomains/passive-DNS relations and its http/https URL objects on
# VirusTotal, to see if the domain has ever been flagged).
#
# VirusTotal's free "Public API" tier is limited to 4 requests/minute and
# 500/day. A single domain check here can easily need a dozen+ calls (one
# per unique passive-DNS IP, on top of the domain/subdomains/resolutions/url
# calls), so _vt_get() self-throttles to roughly one call every 16 seconds
# and the IP-reputation lookups are capped (see run_virustotal_domain_check's
# max_ip_lookups) to avoid burning the whole daily quota - and taking many
# minutes - on one check. This makes the check noticeably slower than the
# original script for domains with lots of passive DNS history; that's the
# deliberate trade-off for staying within the free tier.
# ---------------------------------------------------------------------------

_VT_BASE_URL = "https://www.virustotal.com/api/v3"
_VT_MIN_INTERVAL = 16  # seconds between calls - stays under the 4/min free-tier limit
_VT_RATE_LOCK = threading.Lock()
_VT_LAST_CALL: List[float] = [0.0]


def _vt_rate_limit() -> None:
    with _VT_RATE_LOCK:
        now = time.monotonic()
        wait = _VT_LAST_CALL[0] + _VT_MIN_INTERVAL - now
        if wait > 0:
            time.sleep(wait)
        _VT_LAST_CALL[0] = time.monotonic()


def _vt_get(path: str, api_key: str, params: Optional[Dict[str, Any]] = None, timeout: int = 25) -> Optional[Dict[str, Any]]:
    """Calls a VirusTotal API v3 endpoint. Returns the parsed JSON body, or
    None if VT answered 404 (object not found/never scanned - a normal,
    non-error outcome here). Raises ValueError on any other failure."""
    if not api_key:
        raise ValueError("No VirusTotal API key configured (Custom Tools needs one - see Settings).")

    query = f"?{urlencode(params)}" if params else ""
    url = f"{_VT_BASE_URL}{path}{query}"
    req = Request(url, headers={"accept": "application/json", "x-apikey": api_key, "User-Agent": "ReconCommandCenter/1.0"})

    _vt_rate_limit()
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        if exc.code == 404:
            return None
        try:
            body = exc.read().decode("utf-8", errors="replace").strip()
        except Exception:
            body = ""
        if exc.code == 401:
            raise ValueError("VirusTotal rejected the API key (check Settings).") from exc
        if exc.code == 429:
            detail = f" {body}" if body else ""
            raise ValueError(f"VirusTotal rate limit reached.{detail}") from exc
        detail = f": {body}" if body else "."
        raise ValueError(f"VirusTotal returned HTTP {exc.code}{detail}") from exc
    except URLError as exc:
        raise ValueError(f"Could not reach VirusTotal: {exc.reason}.") from exc
    except Exception as exc:
        raise ValueError(f"VirusTotal request failed: {exc}.") from exc

    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"VirusTotal returned an unexpected (non-JSON) response: {raw[:200]!r}") from exc


def _vt_clean_domain(value: str) -> str:
    value = (value or "").strip().lower()
    value = value.replace("http://", "").replace("https://", "")
    return value.split("/")[0]


def _vt_fmt_date(ts: Any) -> str:
    if not ts:
        return "unknown-date"
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return str(ts)


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def _vt_stats(obj: Dict[str, Any]) -> Dict[str, int]:
    return obj.get("attributes", {}).get("last_analysis_stats", {}) or {}


def _vt_reputation(obj: Dict[str, Any]) -> Dict[str, int]:
    attrs = obj.get("attributes", {}) or {}
    votes = attrs.get("total_votes", {}) or {}
    return {
        "reputation": attrs.get("reputation", 0),
        "malicious_votes": votes.get("malicious", 0),
        "harmless_votes": votes.get("harmless", 0),
    }


def _vt_total_detected(stats: Dict[str, int]) -> int:
    return stats.get("malicious", 0) + stats.get("suspicious", 0)


def _vt_total_engines(stats: Dict[str, int]) -> int:
    return sum(stats.values()) if stats else 0


def _vt_community_negative(obj: Dict[str, Any]) -> bool:
    rep = _vt_reputation(obj)
    return rep["reputation"] < 0 or rep["malicious_votes"] > 0


def _vt_extract_ip(item: Dict[str, Any]) -> Optional[str]:
    attrs = item.get("attributes", {})
    if attrs.get("ip_address"):
        return attrs.get("ip_address")
    if attrs.get("ip"):
        return attrs.get("ip")
    rel = item.get("relationships", {}).get("ip_address", {}).get("data", {})
    if rel.get("id"):
        return rel.get("id")
    return None


def run_virustotal_domain_check(
    domain: str,
    config: Optional[Dict[str, Any]] = None,
    limit: int = 40,
    max_ip_lookups: int = 15,
) -> Dict[str, Any]:
    """Checks a domain's VirusTotal domain object, its subdomains and passive
    DNS (resolutions) relations, and its http/https URL objects, to see if
    the domain has ever been flagged. Mirrors a standalone script the user
    already had; see the module docstring above for the free-tier rate
    limiting and IP-lookup cap this version adds on top of that script."""
    import main as m  # deferred import: avoids a circular import at module load
    cfg = config if config is not None else m.get_config()
    api_key = (cfg.get("virustotal_api_key") or "").strip()
    domain = _vt_clean_domain(domain)

    result: Dict[str, Any] = {
        "input": domain,
        "error": None,
        "found": False,
        "main_domain": None,
        "subdomains_scanned": 0,
        "subdomains_detected": [],
        "resolutions_scanned": 0,
        "resolutions_detected": [],
        "ip_lookups_capped": False,
        "url_objects": [],
        "url_objects_skipped": False,
        "risk": False,
        "link": f"https://www.virustotal.com/gui/domain/{domain}/relations" if domain else None,
    }
    if not domain:
        result["error"] = "A domain is required."
        return result

    try:
        data = _vt_get(f"/domains/{domain}", api_key)
        if not data:
            result["error"] = "Domain not found on VirusTotal (never scanned there yet)."
            return result

        domain_obj = data.get("data", {})
        result["found"] = True
        domain_stats = _vt_stats(domain_obj)
        domain_rep = _vt_reputation(domain_obj)
        main_detected = _vt_total_detected(domain_stats)
        main_total = _vt_total_engines(domain_stats)
        main_negative = _vt_community_negative(domain_obj)
        result["main_domain"] = {
            "detected": main_detected,
            "total": main_total,
            "reputation": domain_rep["reputation"],
            "malicious_votes": domain_rep["malicious_votes"],
            "harmless_votes": domain_rep["harmless_votes"],
            "negative": main_negative,
        }

        # Subdomains
        sub_data = _vt_get(f"/domains/{domain}/subdomains", api_key, {"limit": limit})
        sub_items = (sub_data or {}).get("data", [])
        result["subdomains_scanned"] = len(sub_items)
        for item in sub_items:
            stats = _vt_stats(item)
            detected = _vt_total_detected(stats)
            if detected > 0:
                result["subdomains_detected"].append({
                    "name": item.get("id", "unknown-subdomain"),
                    "detected": detected,
                    "total": _vt_total_engines(stats),
                })

        # Passive DNS / resolutions
        res_data = _vt_get(f"/domains/{domain}/resolutions", api_key, {"limit": limit})
        res_items = (res_data or {}).get("data", [])
        result["resolutions_scanned"] = len(res_items)
        ip_cache: Dict[str, Optional[Dict[str, Any]]] = {}
        ip_lookup_count = 0
        for item in res_items:
            attrs = item.get("attributes", {})
            date = _vt_fmt_date(attrs.get("date"))
            ip = _vt_extract_ip(item)
            if not ip:
                continue
            if ip not in ip_cache:
                if ip_lookup_count >= max_ip_lookups:
                    result["ip_lookups_capped"] = True
                    continue
                ip_response = _vt_get(f"/ip_addresses/{ip}", api_key)
                ip_cache[ip] = ip_response.get("data") if ip_response else None
                ip_lookup_count += 1
            ip_obj = ip_cache.get(ip)
            if not ip_obj:
                continue
            stats = _vt_stats(ip_obj)
            detected = _vt_total_detected(stats)
            if detected > 0:
                result["resolutions_detected"].append({
                    "ip": ip,
                    "date": date,
                    "detected": detected,
                    "total": _vt_total_engines(stats),
                })

        # URL objects (http/https) - skipped if the main domain is already
        # flagged, to save queries (same trade-off the original script made).
        if main_detected == 0:
            for scheme in ("http", "https"):
                url = f"{scheme}://{domain}/"
                url_data = _vt_get(f"/urls/{_vt_url_id(url)}", api_key)
                if not url_data:
                    continue
                url_obj = url_data.get("data", {})
                stats = _vt_stats(url_obj)
                rep = _vt_reputation(url_obj)
                detected = _vt_total_detected(stats)
                negative = _vt_community_negative(url_obj)
                if detected > 0 or negative:
                    result["url_objects"].append({
                        "url": url,
                        "detected": detected,
                        "total": _vt_total_engines(stats),
                        "reputation": rep["reputation"],
                        "malicious_votes": rep["malicious_votes"],
                        "harmless_votes": rep["harmless_votes"],
                    })
        else:
            result["url_objects_skipped"] = True

        result["risk"] = bool(
            main_detected > 0
            or result["subdomains_detected"]
            or result["resolutions_detected"]
            or main_negative
            or result["url_objects"]
        )
    except ValueError as exc:
        result["error"] = str(exc)
    return result


# ---------------------------------------------------------------------------
# Ransomware Monitoring (ransomfeed.it "Lista Rivendicazioni" / claims list)
# ---------------------------------------------------------------------------
#
# ransomfeed.it's country-list page (e.g.
# https://www.ransomfeed.it/?page=stats&subpage=country-list&country=Portugal&y=0)
# ships with an EMPTY table - the real rows are filled in client-side by a
# JS call to the page's own internal AJAX endpoint (same URL, plus
# &ajax=1&offset=&limit=&q=). That endpoint returns a bare HTML fragment
# (meant to be spliced into an existing <tbody>, not a full page), so a
# browser loading it directly drops the stray <tr>/<td> wrapper tags per
# normal HTML-parsing rules and only the inline <a>/<span> content survives
# - which is also why a plain page fetch (no JS) of the *outer* page looks
# empty. Fetching this inner endpoint directly (no JS needed) is what
# actually works. Confirmed via a real browser's network tab + DOM
# inspection while reviewing the live page.
#
# y=0 means "all years" (matches the site's own "Anno 0" label - the
# unfiltered view spans several years of history in one response).

_RANSOMFEED_BASE_URL = "https://www.ransomfeed.it/"

# Deliberately does not require <tr>/<td> wrapper tags around the fields
# (see note above) - it just looks for the distinctive sequence of an id,
# a date, a victim link and a group badge, in order, wherever they appear.
# The ".*?" gaps (lazy, DOTALL) tolerate whatever tags/whitespace sit
# between the fields (e.g. "</td><td>") without depending on their exact
# shape.
_RANSOMFEED_ROW_RE = re.compile(
    r'(\d+).*?'                                  # id_post
    r'(\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2}).*?'    # "DD.MM.YYYY HH:MM"
    r'<a[^>]*href="([^"]*)"[^>]*>(.*?)</a>.*?'   # victim name + link
    r'<span[^>]*>(.*?)</span>',                  # ransomware group badge
    re.S,
)


def _ransomfeed_strip_tags(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", text or "")).strip()


def _ransomfeed_parse_date(raw: str) -> Optional[str]:
    try:
        dt = datetime.strptime(raw.strip(), "%d.%m.%Y %H:%M")
        return dt.replace(tzinfo=timezone.utc).isoformat()
    except Exception:
        return None


def _ransomfeed_parse_page(html_text: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for match in _RANSOMFEED_ROW_RE.finditer(html_text or ""):
        id_post_raw, date_raw, href_raw, victim_raw, group_raw = match.groups()
        try:
            id_post = int(id_post_raw)
        except ValueError:
            continue
        href = html.unescape((href_raw or "").strip())
        detail_url = urljoin(_RANSOMFEED_BASE_URL, href) if href else None
        date_clean = date_raw.strip()
        rows.append({
            "id_post": id_post,
            "victim": _ransomfeed_strip_tags(victim_raw),
            "group": _ransomfeed_strip_tags(group_raw),
            "detected_at": date_clean,
            "detected_at_iso": _ransomfeed_parse_date(date_clean),
            "detail_url": detail_url,
        })
    return rows


def fetch_ransomfeed_country_list(
    country: str = "Portugal",
    year: int = 0,
    page_size: int = 100,
    max_pages: int = 10,
    timeout: int = 20,
) -> List[Dict[str, Any]]:
    """
    Fetches the full claims list for a country from ransomfeed.it's internal
    AJAX endpoint, paging with offset/limit until a short page is returned.
    No API key or session/cookies needed - the endpoint is public and
    stateless.
    """
    all_rows: List[Dict[str, Any]] = []
    seen_ids = set()
    offset = 0
    for _ in range(max_pages):
        params = {
            "page": "stats",
            "subpage": "country-list",
            "ajax": "1",
            "country": country,
            "y": year,
            "offset": offset,
            "limit": page_size,
            "q": "",
        }
        url = f"{_RANSOMFEED_BASE_URL}?{urlencode(params)}"
        req = Request(url, headers={"User-Agent": "ReconCommandCenter/1.0", "Accept": "text/html"})
        with urlopen(req, timeout=timeout) as resp:
            data = resp.read()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("latin-1", errors="ignore")

        page_rows = _ransomfeed_parse_page(text)
        if not page_rows:
            break

        for row in page_rows:
            if row["id_post"] in seen_ids:
                continue
            seen_ids.add(row["id_post"])
            all_rows.append(row)

        if len(page_rows) < page_size:
            break
        offset += page_size

    return all_rows


# ---------------------------------------------------------------------------
# RansomLook (ransomlook.io) - Trending groups + active-group directory
# ("active" = healthy or degraded, i.e. at least one reachable source)
# ---------------------------------------------------------------------------
#
# Unlike ransomfeed.it above, these two pages (/hot and /browse) are plain
# server-rendered HTML with no client-side AJAX involved - confirmed by
# inspecting the real page's network requests while reviewing it (only the
# page's own static assets load, no separate XHR/JSON call), so a direct,
# unauthenticated GET of the page itself is all that's needed. No API key
# required (RansomLook's public API doesn't need one either).

_RANSOMLOOK_BASE_URL = "https://www.ransomlook.io"


class _RansomlookHotParser(HTMLParser):
    """
    Parses /hot's single results table (<table class="rl-table rl-table--hot">).
    Columns (0-indexed): 0 rank, 1 group name+link, 2 posts, 3 delta badge,
    4 trend sparkline (ignored - not replicated, per product decision), 5 last
    post (a <time datetime="..."> plus a "Xh/Xd ago" text node).
    """

    def __init__(self):
        super().__init__()
        self.rows: List[Dict[str, Any]] = []
        self._in_tbody = False
        self._in_row = False
        self._cell_idx = -1
        self._row: Optional[Dict[str, Any]] = None
        self._text_buf: List[str] = []
        self._link_href: Optional[str] = None
        self._time_datetime: Optional[str] = None

    def handle_starttag(self, tag, attrs):
        attrs_d = dict(attrs)
        if tag == "tbody":
            self._in_tbody = True
        elif tag == "tr" and self._in_tbody:
            self._in_row = True
            self._cell_idx = -1
            self._row = {
                "rank": "", "group": "", "group_path": None, "posts": "",
                "delta_text": "", "delta_class": "", "last_post_iso": None,
                "last_post_text": "",
            }
        elif tag == "td" and self._in_row:
            self._cell_idx += 1
            self._text_buf = []
        elif tag == "a" and self._in_row and self._cell_idx == 1:
            self._link_href = attrs_d.get("href")
        elif tag == "span" and self._in_row and self._cell_idx == 3:
            cls = attrs_d.get("class", "")
            if "delta-badge" in cls.split():
                self._row["delta_class"] = cls
        elif tag == "time" and self._in_row and self._cell_idx == 5:
            self._time_datetime = attrs_d.get("datetime")

    def handle_endtag(self, tag):
        if tag == "td" and self._in_row:
            text = "".join(self._text_buf).strip()
            if self._cell_idx == 0:
                self._row["rank"] = text
            elif self._cell_idx == 1:
                self._row["group"] = text
                self._row["group_path"] = self._link_href
                self._link_href = None
            elif self._cell_idx == 2:
                self._row["posts"] = text
            elif self._cell_idx == 3:
                self._row["delta_text"] = text
            elif self._cell_idx == 5:
                self._row["last_post_text"] = text
                self._row["last_post_iso"] = self._time_datetime
        elif tag == "tr" and self._in_row:
            if self._row and self._row.get("group"):
                self.rows.append(self._row)
            self._in_row = False
            self._row = None
        elif tag == "tbody":
            self._in_tbody = False

    def handle_data(self, data):
        if self._in_row and self._cell_idx >= 0:
            self._text_buf.append(data)


class _RansomlookBrowseParser(HTMLParser):
    """
    Parses /browse's card grid. Each entry is an
    <a class="item-card card-type-{group|market|actor}" data-health="...">
    containing a .card-title (name), a .badge-status (post count fraction),
    an optional .badge-neutral (e.g. "parser") and an optional .card-meta
    (description paragraph).
    """

    def __init__(self):
        super().__init__()
        self.entries: List[Dict[str, Any]] = []
        self._card: Optional[Dict[str, Any]] = None
        self._capture: Optional[str] = None
        self._text_buf: List[str] = []

    def handle_starttag(self, tag, attrs):
        attrs_d = dict(attrs)
        classes = (attrs_d.get("class") or "").split()
        if tag == "a" and "item-card" in classes:
            card_type = None
            for c in classes:
                if c.startswith("card-type-") and c != "card-type-chip":
                    card_type = c[len("card-type-"):]
            self._card = {
                "name": "", "type": card_type, "path": attrs_d.get("href"),
                "health": attrs_d.get("data-health"), "status_badge": "",
                "has_parser": False, "description": "",
            }
            return
        if self._card is None:
            return
        if tag == "h3" and "card-title" in classes:
            self._capture = "title"
            self._text_buf = []
        elif tag == "span" and "badge-status" in classes:
            self._capture = "status"
            self._text_buf = []
        elif tag == "span" and "badge-neutral" in classes:
            self._capture = "neutral"
            self._text_buf = []
        elif tag == "p" and "card-meta" in classes:
            self._capture = "meta"
            self._text_buf = []

    def handle_endtag(self, tag):
        if self._card is None:
            return
        if tag == "a":
            if self._card.get("name"):
                self.entries.append(self._card)
            self._card = None
            self._capture = None
            return
        if tag in ("h3", "span", "p") and self._capture:
            text = "".join(self._text_buf).strip()
            if self._capture == "title":
                self._card["name"] = text
            elif self._capture == "status":
                self._card["status_badge"] = text
            elif self._capture == "neutral":
                if text.lower() == "parser":
                    self._card["has_parser"] = True
            elif self._capture == "meta":
                self._card["description"] = text
            self._capture = None

    def handle_data(self, data):
        if self._capture:
            self._text_buf.append(data)


def _ransomlook_normalize_dt(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    raw = raw.strip()
    fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in raw else "%Y-%m-%d %H:%M:%S"
    try:
        dt = datetime.strptime(raw, fmt)
        return dt.replace(tzinfo=timezone.utc).isoformat()
    except Exception:
        return None


def fetch_ransomlook_hot(timeout: int = 20) -> List[Dict[str, Any]]:
    url = f"{_RANSOMLOOK_BASE_URL}/hot"
    req = Request(url, headers={"User-Agent": "ReconCommandCenter/1.0", "Accept": "text/html"})
    with urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="ignore")

    parser = _RansomlookHotParser()
    parser.feed(text)

    rows = []
    for r in parser.rows:
        try:
            rank = int(re.sub(r"\D", "", r["rank"])) if re.sub(r"\D", "", r["rank"]) else None
        except ValueError:
            rank = None
        try:
            posts = int(re.sub(r"\D", "", r["posts"])) if re.sub(r"\D", "", r["posts"]) else None
        except ValueError:
            posts = None
        group_path = r.get("group_path") or ""
        rows.append({
            "rank": rank,
            "group": r["group"],
            "group_url": urljoin(_RANSOMLOOK_BASE_URL, group_path) if group_path else None,
            "posts": posts,
            "delta_text": r["delta_text"],
            "delta_class": r["delta_class"],
            "last_post_iso": _ransomlook_normalize_dt(r["last_post_iso"]),
            "last_post_text": r["last_post_text"],
        })
    return rows


def fetch_ransomlook_browse_active(timeout: int = 30) -> List[Dict[str, Any]]:
    """
    Returns every /browse entry ransomlook.io currently marks "healthy" or
    "degraded" - i.e. anything with at least one reachable source/mirror.
    Only "offline" (no reachable source at all) is left out.
    """
    url = f"{_RANSOMLOOK_BASE_URL}/browse"
    req = Request(url, headers={"User-Agent": "ReconCommandCenter/1.0", "Accept": "text/html"})
    with urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="ignore")

    parser = _RansomlookBrowseParser()
    parser.feed(text)

    return [
        {
            "name": e["name"],
            "type": e["type"],
            "health": e.get("health"),
            "url": urljoin(_RANSOMLOOK_BASE_URL, e["path"]) if e.get("path") else None,
            "status_badge": e["status_badge"],
            "has_parser": e["has_parser"],
            "description": e["description"],
        }
        for e in parser.entries
        if e.get("health") in ("healthy", "degraded")
    ]


# ---------------------------------------------------------------------------
# VECERT Threat Intel (analyzer.vecert.io) - Forums search
# ---------------------------------------------------------------------------
#
# The user has a paid VECERT API plan and retrieves HTML results from it
# themselves (outside this app); this module just parses whatever HTML they
# upload and extracts the case cards from it. No fetching, cookies or
# credentials of any kind are handled here - it's a pure parser.
#
# One <div class="cyber-card"> per case, same markup as the site's own
# /forums results page (confirmed via live inspection earlier).

_VECERT_CARD_START_RE = re.compile(r'<div[^>]*\bclass="[^"]*\bcyber-card\b[^"]*"', re.S)
_VECERT_PAGE_IND_RE = re.compile(r'PAGE\s*(\d+)\s*/\s*(\d+)', re.I)
_VECERT_LIMITED_REPORTS_RE = re.compile(r'limitedReports\s*[:=]\s*')
_VECERT_LIMITED_REPORT_OBJ_RE = re.compile(
    r'\{[^{}]*?"id"\s*:\s*(\d+)[^{}]*?"photo"\s*:\s*"([^"]*)"[^{}]*?\}', re.S,
)


def _vecert_tag_text(class_name: str, block: str) -> Optional[str]:
    m = re.search(
        r'class="[^"]*\b' + re.escape(class_name) + r'\b[^"]*"[^>]*>\s*([^<]*)',
        block, re.S,
    )
    if not m:
        return None
    text = html.unescape(m.group(1).strip())
    return text or None


def _vecert_extract_cases(html_text: str) -> List[Dict[str, Any]]:
    starts = [m.start() for m in _VECERT_CARD_START_RE.finditer(html_text)]
    cases: List[Dict[str, Any]] = []
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(html_text)
        block = html_text[start:end]

        case_m = re.search(r'CASE #(\d+)', block)
        if not case_m:
            continue
        source_m = re.search(r'source-badge--(\w+)', block)
        pubs_m = re.search(r'(\d+)\s+publications?', block, re.IGNORECASE)
        date_m = re.search(r'DATE:\s*</strong>\s*(\d{4}-\d{2}-\d{2})', block)
        country_m = re.search(r'COUNTRY VICTIM:\s*</strong>\s*([^<]*)', block)

        cases.append({
            "case_id": case_m.group(1),
            "source_type": source_m.group(1) if source_m else None,
            "title": _vecert_tag_text("card-title-tech", block),
            "sector": _vecert_tag_text("sector-badge", block),
            "actor": _vecert_tag_text("tech-badge", block),
            "stars": len(re.findall(r'is-active', block)),
            "publications": int(pubs_m.group(1)) if pubs_m else None,
            "date": date_m.group(1) if date_m else None,
            "country": html.unescape(country_m.group(1).strip()) if country_m and country_m.group(1).strip() else None,
        })
    return cases


def _vecert_extract_limited_report_photos(html_text: str) -> Dict[str, str]:
    """
    Alongside the .cyber-card markup, the page embeds a `limitedReports`
    JSON array elsewhere (e.g. inside a <script> block) with one entry per
    case, keyed by the same numeric "id" as "CASE #<id>" in the card, holding
    a base64 data-URI preview photo under "photo". Returns {case_id: photo}.
    Pure text scan, no execution of any embedded script.
    """
    photos: Dict[str, str] = {}
    marker = _VECERT_LIMITED_REPORTS_RE.search(html_text)
    if not marker:
        return photos
    start = html_text.find('[', marker.end())
    if start == -1:
        return photos

    # Bracket/brace-aware scan for the matching ']', skipping over quoted
    # strings (the base64 photo data lives inside one such string) so a stray
    # '[' / ']' / '{' / '}' character never appears unescaped there anyway,
    # but this keeps the scan correct regardless.
    depth = 0
    in_string = False
    escape = False
    end = None
    for i in range(start, len(html_text)):
        ch = html_text[i]
        if in_string:
            if escape:
                escape = False
            elif ch == '\\':
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in '[{':
            depth += 1
        elif ch in ']}':
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    if end is None:
        return photos

    raw = html_text[start:end]
    try:
        reports = json.loads(raw)
        for item in reports:
            if isinstance(item, dict) and "id" in item and item.get("photo"):
                photos[str(item["id"])] = item["photo"]
        return photos
    except Exception:
        pass

    # Fallback (e.g. trailing commas or other non-strict-JSON quirks):
    # pull id/photo pairs straight out of each {...} object with a regex.
    for obj_match in _VECERT_LIMITED_REPORT_OBJ_RE.finditer(raw):
        photos[obj_match.group(1)] = obj_match.group(2)
    return photos


def parse_vecert_html(html_text: str) -> Tuple[List[Dict[str, Any]], int]:
    """
    Parses an HTML page the user uploaded (retrieved themselves from their
    paid VECERT API) and extracts the case cards from it. Pure parsing, no
    network access - returns (cases, total_pages) where total_pages is the
    "PAGE x / y" indicator if present in the markup (1 if not found, e.g.
    when the uploaded file is an API fragment with no pagination chrome).
    """
    total_pages = 1
    page_match = _VECERT_PAGE_IND_RE.search(html_text)
    if page_match:
        total_pages = int(page_match.group(2))

    photos = _vecert_extract_limited_report_photos(html_text)

    seen_ids: set = set()
    cases: List[Dict[str, Any]] = []
    for c in _vecert_extract_cases(html_text):
        if c["case_id"] not in seen_ids:
            seen_ids.add(c["case_id"])
            c["photo"] = photos.get(c["case_id"])
            cases.append(c)

    return cases, total_pages


_TELEGRAM_API_BASE = "https://api.telegram.org"


def format_vecert_telegram_message(case: Dict[str, Any]) -> str:
    """
    Formats one parsed VECERT case (see parse_vecert_html) as an HTML-formatted
    Telegram message body (for send_telegram_message's parse_mode="HTML").
    """
    def esc(value: Optional[Any]) -> str:
        return html.escape(str(value)) if value not in (None, "") else "—"

    lines = [
        f"\U0001F6A8 <b>New VECERT case #{esc(case.get('case_id'))}</b>",
        f"<b>{esc(case.get('title') or case.get('case_id'))}</b>",
    ]
    if case.get("sector"):
        lines.append(esc(case.get("sector")))
    lines.append(f"Threat actor: {esc(case.get('actor'))}")
    lines.append(f"Date: {esc(case.get('date'))}")
    lines.append(f"Country victim: {esc(case.get('country'))}")
    return "\n".join(lines)


def send_telegram_message(bot_token: str, chat_id: str, text: str, timeout: int = 15) -> Tuple[bool, str]:
    """
    Sends a message via the Telegram Bot API
    (https://core.telegram.org/bots/api#sendmessage). Returns (success,
    error_message) - error_message is "" on success. The bot token and chat
    id are whatever the user configured in Settings (their own bot, created
    via @BotFather, talking to a chat/channel they control) - this function
    just replays them verbatim against Telegram's own API, same posture as
    the VirusTotal/ViewDNS API key handling elsewhere in this app.
    """
    bot_token = (bot_token or "").strip()
    chat_id = (chat_id or "").strip()
    if not bot_token or not chat_id:
        return False, "Telegram bot token or chat ID not configured."

    url = f"{_TELEGRAM_API_BASE}/bot{bot_token}/sendMessage"
    body = json.dumps({
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }).encode("utf-8")
    req = Request(url, data=body, headers={
        "Content-Type": "application/json",
        "User-Agent": "ReconCommandCenter/1.0",
    }, method="POST")

    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        try:
            body_text = exc.read().decode("utf-8", errors="replace").strip()
        except Exception:
            body_text = ""
        detail = f": {body_text}" if body_text else "."
        return False, f"Telegram API returned HTTP {exc.code}{detail}"
    except URLError as exc:
        return False, f"Could not reach Telegram API: {exc.reason}."
    except Exception as exc:
        return False, f"Telegram request failed: {exc}."

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return False, f"Telegram returned an unexpected (non-JSON) response: {raw[:200]!r}"
    if not data.get("ok"):
        return False, f"Telegram API error: {data.get('description') or data}"
    return True, ""
