"""Optional lookups with outside services: urlscan.io and domain registration records."""

import json
import os
import re
import time
import urllib.error
from datetime import datetime, timezone
from urllib.parse import urlencode

from .analyse import MATCH, REVIEW, TRUSTED, Finding, host_of, site_of
from .fetch import FetchError

SEARCH = "https://urlscan.io/api/v1/search/"
DOMAIN = re.compile(r"(?:[a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}")


def _domain(value):
    value = host_of(value if "://" in value else "https://" + value)
    if not DOMAIN.fullmatch(value):
        raise FetchError(f"not a domain name: {value}")
    return value


def search(fetch, query, size=100):
    """One urlscan.io search. This only reads the public archive, it does not submit a scan."""
    key = os.environ.get("URLSCAN_API_KEY")
    headers = {"API-Key": key} if key else {}
    url = SEARCH + "?" + urlencode({"q": query, "size": size})
    for attempt in range(2):
        try:
            data = json.loads(fetch(url, "darksword-site-checker", headers).body)
            return data.get("results", [])
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt == 0:
                wait = e.headers.get("X-Rate-Limit-Reset-After", "")
                if wait.isdigit() and int(wait) <= 60:
                    time.sleep(int(wait) + 1)
                    continue
                raise FetchError("urlscan.io rate limit reached. Try later, or set URLSCAN_API_KEY") from e
            hint = ". Set URLSCAN_API_KEY to use a free account" if e.code in (400, 401, 403) and not key else ""
            raise FetchError(f"urlscan.io answered HTTP {e.code}{hint}") from e
        except ValueError as e:
            raise FetchError("urlscan.io sent an answer that is not JSON") from e


def history(fetch, site, indicators, days=365, batch=40):
    """Archived scans in which this site contacted a listed attacker domain."""
    site = _domain(site)
    site = site[4:] if site.startswith("www.") else site
    domains, found = indicators.confirmed_domains(), {}
    for i in range(0, len(domains), batch):
        names = " OR ".join(f'"{d}"' for d in domains[i:i + batch])
        for r in search(fetch, f'page.domain:"{site}" AND domain:({names}) AND date:>now-{int(days)}d'):
            found[r["_id"]] = r
    if not found:
        return []
    scans = sorted(found.values(), key=lambda r: r["task"]["time"])
    first, last = scans[0]["task"]["time"][:10], scans[-1]["task"]["time"][:10]
    return [Finding(MATCH, "archived scan",
                    f"{len(scans)} public scans of {site} contacted a listed attacker domain, between {first} and {last}",
                    f"https://urlscan.io/result/{scans[-1]['_id']}/")]


def hunt(fetch, indicator, days=30, size=100):
    """Sites whose archived scans contacted this domain.

    Returns ({site: (date, scan link)}, whether there may be more).
    """
    indicator = _domain(indicator)
    sites = {}
    rows = search(fetch, f'domain:"{indicator}" AND date:>now-{int(days)}d', size)
    for r in rows:
        name = r.get("page", {}).get("domain", "")
        if name and site_of(name) != site_of(indicator):
            sites.setdefault(name, (r["task"]["time"][:10], f"https://urlscan.io/result/{r['_id']}/"))
    return sites, len(rows) >= size


def young_domains(fetch, hosts, days=60, now=None):
    """Flag outside domains registered recently. Returns (findings, not checked)."""
    now = now or datetime.now(timezone.utc)
    findings, failed = [], []
    for site in sorted({site_of(h) for h in hosts} - TRUSTED):
        if not DOMAIN.fullmatch(site) or re.fullmatch(r"[\d.]+", site):
            continue
        try:
            record = json.loads(fetch(f"https://rdap.org/domain/{site}", "darksword-site-checker").body)
            date = next(e["eventDate"] for e in record.get("events", []) if e.get("eventAction") == "registration")
            created = datetime.fromisoformat(date.replace("Z", "+00:00"))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
        except (FetchError, urllib.error.HTTPError, ValueError, StopIteration, AttributeError):
            failed.append((site, "no registration date available"))
            continue
        age = (now - created).days
        if age <= days:
            findings.append(Finding(REVIEW, "new domain", f"{site} was registered {age} days ago", site))
    return findings, failed
