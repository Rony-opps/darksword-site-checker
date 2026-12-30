"""Load the published indicators and look hosts, URLs and hashes up in them."""

import csv
import io
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

DATA = Path(__file__).parent / "data"
FEED = "https://raw.githubusercontent.com/netsec-it/ios-exploit-delivery-tracker/main/data/"
FEED_FILES = {
    "delivery-hosts.csv": {"value", "type", "role", "detection", "evidence", "source_url"},
    "hashes.csv": {"sha256", "detection", "artifact", "evidence", "source_url"},
}
# Shared or legitimate services that the tracker lists only for context.
IGNORED_ROLES = {"legitimate_service", "supporting_service"}


@dataclass(frozen=True)
class Indicator:
    value: str
    confirmed: bool  # False: linked to an incident, but its role is not established
    evidence: str
    source: str


def cache_dir():
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "darksword-site-checker"


def parse_feed(name, text):
    rows = list(csv.DictReader(io.StringIO(text)))
    missing = FEED_FILES[name] - set(rows[0] if rows else ())
    if missing:
        raise ValueError(f"{name} is not in the expected format (missing {sorted(missing)})")
    return rows


class Indicators:
    def __init__(self):
        self.hosts = {}
        self.urls = {}
        self.hashes = {}
        self.age_days = None

    @classmethod
    def load(cls, cache=None):
        """Use the downloaded lists if there are any, otherwise the bundled copy."""
        self = cls()
        cache = Path(cache) if cache else cache_dir()
        folder = cache if all((cache / f).is_file() for f in FEED_FILES) else DATA
        if folder == cache:
            oldest = min((cache / f).stat().st_mtime for f in FEED_FILES)
            self.age_days = int((time.time() - oldest) / 86400)
        for row in parse_feed("delivery-hosts.csv", (folder / "delivery-hosts.csv").read_text("utf-8")):
            if row["role"] in IGNORED_ROLES:
                continue
            item = Indicator(row["value"].lower(), row["detection"] == "yes", row["evidence"], row["source_url"])
            (self.urls if row["type"] == "url" else self.hosts)[item.value] = item
        for row in parse_feed("hashes.csv", (folder / "hashes.csv").read_text("utf-8")):
            if row["detection"] == "yes":
                evidence = f"{row['artifact']} ({row['evidence']})"
                self.hashes[row["sha256"].lower()] = Indicator(row["sha256"], True, evidence, row["source_url"])
        # Our own list wins: it holds hosts that a named report calls malicious.
        with open(DATA / "extra-indicators.csv", encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                item = Indicator(row["value"], True, row["evidence"], row["source_url"])
                (self.hashes if row["type"] == "sha256" else self.hosts)[item.value] = item
        return self

    def host(self, host):
        """Match a host or any parent domain of it. A confirmed match wins."""
        host = (host or "").lower().strip(".")
        if len(host) > 253:
            return None
        if re.fullmatch(r"[\d.]+", host):
            return self.hosts.get(host)
        parts = host.split(".")
        found = [self.hosts[h] for i in range(len(parts) - 1) if (h := ".".join(parts[i:])) in self.hosts]
        return next((i for i in found if i.confirmed), found[0] if found else None)

    def url(self, url):
        try:
            hit = self.host(urlsplit(url).hostname)
        except ValueError:
            return None
        if hit:
            return hit
        bare = re.sub(r"^https?:", "", url.lower())
        for value, item in self.urls.items():
            if bare.startswith(re.sub(r"^https?:", "", value)):
                return item
        return None

    def confirmed_domains(self):
        return sorted(v for v, i in self.hosts.items() if i.confirmed and not re.fullmatch(r"[\d.]+", v))


def update(fetch, cache=None):
    """Download the tracker's current lists. Nothing is replaced unless every file is valid."""
    cache = Path(cache) if cache else cache_dir()
    texts = {}
    for name in FEED_FILES:
        text = fetch(FEED + name).body.decode("utf-8")
        parse_feed(name, text)
        texts[name] = text
    cache.mkdir(parents=True, exist_ok=True)
    for name, text in texts.items():
        temp = cache / (name + ".tmp")
        temp.write_text(text, encoding="utf-8")
        temp.replace(cache / name)
    return cache
