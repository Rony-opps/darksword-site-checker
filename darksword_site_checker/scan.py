"""Scan one website: a few pages, plus the scripts that they load."""

import time
import urllib.error
import urllib.robotparser
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit

from .analyse import MATCH, REVIEW, TRUSTED, Finding, Page, check_code, check_hash, check_page, host_of, listed, site_of
from .fetch import DESKTOP, IPHONE, BlockedHost, FetchError

SKIP = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".pdf", ".zip", ".mp3", ".mp4", ".css", ".xml", ".ics", ".doc", ".docx")


@dataclass
class Result:
    site: str
    findings: list = field(default_factory=list)
    pages: list = field(default_factory=list)
    scripts: int = 0
    not_checked: list = field(default_factory=list)  # (address, reason)
    third_parties: set = field(default_factory=set)

    @property
    def verdict(self):
        levels = {f.level for f in self.findings}
        if MATCH in levels:
            return "match"
        if REVIEW in levels:
            return "review"
        return "nothing-found" if self.pages else "not-checked"

    def add(self, findings):
        for f in findings:
            if f not in self.findings:
                self.findings.append(f)


def normalise(site):
    site = site.strip()
    return site if "://" in site else "https://" + site


def _reason(error):
    return f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError) else str(error)


def _robots(fetch, start):
    rules = urllib.robotparser.RobotFileParser()
    try:
        rules.parse(fetch(urljoin(start, "/robots.txt")).text.splitlines())
    except (FetchError, urllib.error.HTTPError):
        rules.parse([])
    return rules


def scan(site, fetch, indicators, max_pages=5, max_scripts=80, delay=1.0, compare=True):
    start = normalise(site)
    result = Result(site)
    queue, queued, scripts = [start], {start}, {}
    robots = None
    while queue and len(result.pages) < max_pages:
        url = queue.pop(0)
        if result.pages:
            robots = robots or _robots(fetch, result.pages[0])
            if not robots.can_fetch("*", url):
                result.not_checked.append((url, "robots.txt asks crawlers not to read it"))
                continue
            time.sleep(delay)
        try:
            response = fetch(url, IPHONE)
        except BlockedHost as e:
            how = "is a listed address itself" if e.url.rstrip("/") == url.rstrip("/") else f"is where {url} redirects iPhones"
            result.add([listed(e.indicator, host_of(e.url), url, how)])
            continue
        except (FetchError, urllib.error.HTTPError) as e:
            result.not_checked.append((url, _reason(e)))
            continue
        if result.pages and site_of(host_of(response.url)) != site_of(host_of(result.pages[0])):
            continue
        if "html" not in response.content_type.lower() and response.content_type:
            result.not_checked.append((url, f"not a web page ({response.content_type})"))
            continue
        if response.truncated:
            result.not_checked.append((url, "page is very large, only the first 8 MB was read"))
        page = Page(response.text, response.url)
        first = not result.pages
        result.pages.append(response.url)
        result.add(check_hash(response.body, response.url, indicators))
        result.add(check_page(page, response.url, indicators))
        own = site_of(host_of(response.url))
        for address in page.scripts + [u for u, _ in page.frames]:
            if host_of(address) and site_of(host_of(address)) != own:
                result.third_parties.add(host_of(address))
        for address in page.scripts:
            scripts.setdefault(address, response.url)
        if first and compare:
            _compare(result, fetch, url, page, own)
        for link in page.links:
            link = urldefrag(link)[0]
            if (urlsplit(link).scheme in ("http", "https") and host_of(link) == host_of(response.url)
                    and link not in queued and link.rstrip("/") != response.url.rstrip("/")
                    and not urlsplit(link).path.lower().endswith(SKIP)):
                queued.add(link)
                queue.append(link)
    _check_scripts(result, fetch, indicators, scripts, max_scripts)
    return result


def _compare(result, fetch, url, phone_page, own):
    """Flag outside hosts that only the iPhone version of the page loads."""
    try:
        desktop = Page(fetch(url, DESKTOP).text, url)
    except (FetchError, urllib.error.HTTPError) as e:
        result.not_checked.append((url, f"desktop version for comparison: {_reason(e)}"))
        return
    def hosts(page):
        return {host_of(u) for u in page.scripts + [f for f, _ in page.frames]}
    for host in sorted(hosts(phone_page) - hosts(desktop) - {""}):
        if site_of(host) != own and site_of(host) not in TRUSTED:
            result.add([Finding(REVIEW, "iPhone only", f"{host} is loaded for iPhones but not for desktop browsers", url)])


def _check_scripts(result, fetch, indicators, scripts, limit):
    own = site_of(host_of(result.pages[0])) if result.pages else ""
    for number, (address, page) in enumerate(scripts.items()):
        if urlsplit(address).scheme not in ("http", "https"):
            if address.startswith("data:"):
                result.add(check_code(address, f"{page} (data: script)", indicators, own))
            continue
        if indicators.url(address):
            continue  # already reported, and must not be contacted
        if number >= limit:
            result.not_checked.append((address, "over the script limit"))
            continue
        try:
            response = fetch(address, IPHONE, {"Referer": page})
        except BlockedHost as e:
            result.add([listed(e.indicator, host_of(e.url), page, f"is where the script {address} leads")])
            continue
        except (FetchError, urllib.error.HTTPError) as e:
            result.not_checked.append((address, _reason(e)))
            continue
        result.scripts += 1
        if response.truncated:
            result.not_checked.append((address, "script is very large, only the first 8 MB was read"))
        result.add(check_hash(response.body, address, indicators))
        result.add(check_code(response.text, address, indicators, own, trusted=site_of(host_of(address)) in TRUSTED))
