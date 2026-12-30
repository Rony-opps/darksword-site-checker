"""Command line."""

import argparse
import json
import re
import sys
from dataclasses import asdict

from . import __version__, lookups
from .analyse import HOST
from .fetch import Fetcher, FetchError
from .indicators import Indicators, update
from .scan import scan

HEADLINES = {
    "match": "KNOWN ATTACK INDICATOR FOUND. Treat as compromised until someone has checked it.",
    "review": "NEEDS A HUMAN LOOK. Nothing here is on a known-bad list, but something is unusual.",
    "nothing-found": "NOTHING FOUND. This does not prove the site is safe.",
    "not-checked": "COULD NOT CHECK. No page could be read.",
}
ARCHIVE_ONLY = "FOUND IN PAST SCANS. Archived scans of this site contacted an attacker address. The pages read today did not, so check whether it was cleaned up."
EXIT = {"nothing-found": 0, "review": 1, "match": 2, "not-checked": 3}
OWN_LINKS = ("https://urlscan.io/result/",)


def defang(text):
    """Break addresses so that nobody opens one by accident."""
    if text.startswith(OWN_LINKS):
        return text
    text = re.sub(r"\bhttp(s?)://", r"hxxp\1://", text)
    return HOST.sub(lambda m: "[.]".join(m[0].rsplit(".", 1)), text)


def printable(text):
    return "".join(c if c.isprintable() else "?" for c in text)


def headline(result):
    kinds = {f.kind for f in result.findings if f.level == "match"}
    return ARCHIVE_ONLY if kinds == {"archived scan"} and result.pages else HEADLINES[result.verdict]


def show(result):
    print(f"\n{printable(result.site)}\n  {headline(result)}")
    for f in sorted(result.findings, key=lambda f: f.level):
        print(f"  [{f.level.upper()}] {f.kind}: {printable(defang(f.detail))}")
        print(f"      in {printable(defang(f.where))[:200]}")
        if f.source:
            print(f"      report: {printable(f.source)}")
    print(f"  Checked {len(result.pages)} pages and {result.scripts} scripts.", end="")
    print(f" Could not check {len(result.not_checked)} items:" if result.not_checked else "")
    for address, reason in result.not_checked[:10]:
        print(f"      {printable(defang(address))[:120]} ({printable(reason)[:120]})")
    if len(result.not_checked) > 10:
        print(f"      and {len(result.not_checked) - 10} more (see --json)")


def as_dict(result):
    return {
        "site": result.site, "verdict": result.verdict, "meaning": headline(result),
        "findings": [asdict(f) for f in result.findings], "pages": result.pages,
        "scripts_checked": result.scripts, "third_parties": sorted(result.third_parties),
        "not_checked": [{"address": a, "reason": r} for a, r in result.not_checked],
    }


def build_parser():
    p = argparse.ArgumentParser(prog="darksword-site-checker", description=(
        "Check websites for signs of the DarkSword and Coruna iPhone attacks. "
        "It reads page source without running it and never contacts listed attacker addresses."))
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="check one or more websites")
    s.add_argument("sites", nargs="*", help="for example example.com.au")
    s.add_argument("--file", help="text file with one site per line")
    s.add_argument("--pages", type=int, default=5, help="pages to read per site (default 5)")
    s.add_argument("--max-scripts", type=int, default=80, help="scripts to read per site (default 80)")
    s.add_argument("--delay", type=float, default=1.0, help="seconds between pages (default 1)")
    s.add_argument("--domain-age", action="store_true", help="flag newly registered outside domains (asks rdap.org)")
    s.add_argument("--urlscan", action="store_true", help="also search the urlscan.io archive (sends it the site name)")
    s.add_argument("--allow-private", action="store_true", help="allow localhost and internal addresses, for staging sites")
    s.add_argument("--json", action="store_true", help="print JSON")

    h = sub.add_parser("hunt", help="list sites that urlscan.io saw contacting a domain")
    h.add_argument("domain", help="attacker domain. It is only searched for, never contacted")
    h.add_argument("--days", type=int, default=30)
    h.add_argument("--json", action="store_true")

    sub.add_parser("update", help="download the latest indicator lists")
    return p


def run_scan(args):
    sites = list(args.sites)
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            sites += [line.split("#")[0].strip() for line in f]
    sites = list(dict.fromkeys(s for s in sites if s))
    if not sites:
        print("Give at least one site, or --file.", file=sys.stderr)
        return 3
    indicators = Indicators.load()
    if indicators.age_days is None:
        print("Using the indicator lists bundled with this version. Run 'update' for the latest.", file=sys.stderr)
    elif indicators.age_days >= 7:
        print(f"The indicator lists are {indicators.age_days} days old. Run 'update'.", file=sys.stderr)
    fetch = Fetcher(indicators, allow_private=args.allow_private)
    results = []
    for site in sites:
        result = scan(site, fetch, indicators, args.pages, args.max_scripts, args.delay)
        if args.domain_age:
            findings, failed = lookups.young_domains(fetch, result.third_parties)
            result.add(findings)
            result.not_checked += failed
        if args.urlscan:
            try:
                result.add(lookups.history(fetch, site, indicators))
            except FetchError as e:
                result.not_checked.append(("urlscan.io archive", str(e)))
        results.append(result)
        if not args.json:
            show(result)
    if args.json:
        print(json.dumps([as_dict(r) for r in results], indent=2))
    verdicts = {r.verdict for r in results}
    return EXIT[next(v for v in ("match", "review", "not-checked", "nothing-found") if v in verdicts)]


def run_hunt(args):
    sites, more = lookups.hunt(Fetcher(Indicators.load()), args.domain, args.days)
    if args.json:
        print(json.dumps([{"site": s, "date": d, "scan": u} for s, (d, u) in sites.items()], indent=2))
        return 0
    for site, (date, link) in sites.items():
        print(f"{date}  {printable(defang(site)):40}  {link}")
    print(f"\n{len(sites)} sites. A listing means that a scan of the site contacted the domain. "
          "Check the scan, then tell the owner privately before you name anyone.")
    if more:
        print("Only the newest 100 scans were read, so there may be more sites. Try a smaller --days.")
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return run_scan(args)
        if args.command == "hunt":
            return run_hunt(args)
        folder = update(Fetcher(Indicators.load()))
        fresh = Indicators.load()
        print(f"Updated: {len(fresh.hosts)} hosts and {len(fresh.hashes)} file hashes in {folder}")
        return 0
    except (FetchError, OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 3
