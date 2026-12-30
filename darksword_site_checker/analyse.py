"""Look for signs of compromise in page source and scripts. Nothing here runs the code."""

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

MATCH = "match"    # on a published list, or a string that is specific to the kits
REVIEW = "review"  # unusual, but there can be an innocent reason


@dataclass(frozen=True)
class Finding:
    level: str
    kind: str
    detail: str
    where: str
    source: str = ""


# Strings published in the iVerify, Google, Ransomnews and Report URI write-ups.
KIT_MARKERS = [
    (r"__sw9if\b|[\"']_sw9[\"']", "injector session marker _sw9"),
    (r"__XINIOS_BEACON__", "beacon-shim configuration name"),
    (r"\bhq_devid\b", "device ID storage key hq_devid"),
    (r"\brce_(?:loader|module|worker)[\w.]*\.js\b", "exploit loader file name"),
    (r"/weifile/|\btaiji\.html\b", "kit router path"),
    (r"\bwindow\.__k7b\b|data-channel-code=[\"']02111110", "Optimizely wave loader marker"),
    (r"5b4c8fea5cbcee273e8d830f52-temfp\.js", "fingerprinting script path"),
    (r"uhfiu27fajf2948fjfefaa42", "watering hole loader token"),
]
KIT_MARKERS = [(re.compile(p), label) for p, label in KIT_MARKERS]

# Common services. Their own hidden frames are normal, so only the lists apply to them.
TRUSTED = {
    "googletagmanager.com", "google-analytics.com", "google.com", "googleapis.com", "gstatic.com",
    "doubleclick.net", "googlesyndication.com", "googleadservices.com", "youtube.com", "recaptcha.net",
    "facebook.com", "facebook.net", "microsoft.com", "bing.com", "clarity.ms", "msauth.net",
    "microsoftonline.com", "cloudflare.com", "cloudflareinsights.com", "cloudflarestream.com",
    "jsdelivr.net", "jsdelivr.com", "unpkg.com", "jquery.com", "bootstrapcdn.com", "fontawesome.com",
    "stripe.com", "stripe.network", "paypal.com", "paypalobjects.com", "linkedin.com", "licdn.com",
    "twitter.com", "x.com", "tiktok.com", "hotjar.com", "hubspot.com", "hs-scripts.com", "shopify.com",
    "shopifycdn.com", "wp.com", "wordpress.com", "vimeo.com", "typekit.net", "adobedtm.com",
    "demdex.net", "criteo.com", "criteo.net", "hcaptcha.com", "microsoftonline-p.com", "googletagservices.com",
}
BRANDS = ["googlefonts", "googleapis", "googletagmanager", "googleanalytics", "googlesyndication", "gstatic",
          "jquery", "cloudflare", "jsdelivr", "bootstrapcdn", "fontawesome", "microsoft"]
TWO_PART_SUFFIXES = {"com", "net", "org", "gov", "edu", "co", "ac", "asn", "id", "or", "ne", "go"}

HOST = re.compile(r"(?<![\w.-])(?:[a-z0-9_-]{1,63}\.)+[a-z0-9-]{1,63}(?![\w-])", re.I)
CREATES_FRAME = re.compile(r"createElement\(\s*[\"'`]iframe[\"'`]\s*\)|<iframe\b", re.I)
HIDING = {
    "off-screen": re.compile(r"(?:left|top)[\"']?\s*[:=,]\s*[\"'`]?\s*-\d{3,}", re.I),
    "transparent": re.compile(r"opacity[\"']?\s*[:=,]\s*[\"'`]?\s*(?:0?\.0\d*|0)(?![\d.])", re.I),
    "tiny": re.compile(r"(?:width|height)[\"']?\s*[:=,]\s*[\"'`]?\s*(?:0x)?[012](?:px)?(?![\d.%a-z])", re.I),
}


def site_of(host):
    """Registrable domain, near enough: example.com.au for www.example.com.au."""
    host = (host or "").lower().strip(".")
    if re.fullmatch(r"[\d.]+", host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _one_edit(a, b):
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long = sorted((a, b), key=len)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))


def lookalike(host):
    """Name the well-known service that a domain imitates, if any."""
    site = site_of(host)
    if site in TRUSTED or "." not in site:
        return None
    label = site.split(".")[0].replace("-", "")
    return next((b for b in BRANDS if b in label or _one_edit(b, label)), None)


class Page(HTMLParser):
    """Collect everything in the HTML that loads or runs code."""

    def __init__(self, html, url):
        super().__init__(convert_charrefs=True)
        self.base = url
        self.scripts = []   # external script addresses
        self.frames = []    # (address, attributes)
        self.inline = []    # inline script and event handler text
        self.links = []
        self.other = []     # other loaded resources
        self._script = None
        self.feed(html)
        self.close()
        self._end_script()

    def _join(self, value):
        try:
            return urljoin(self.base, value.strip())
        except ValueError:
            return ""

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        src = a.get("src") or a.get("data-src")
        if tag == "base" and a.get("href"):
            self.base = self._join(a["href"]) or self.base
        elif tag == "script":
            self._end_script()
            if src:
                self.scripts.append(self._join(src))
            self._script = [" ".join(f'{k}="{v}"' for k, v in attrs if k != "src"), "\n"]
        elif tag in ("iframe", "frame", "embed", "object"):
            address = src or a.get("data") or ""
            self.frames.append((self._join(address) if address else "", a))
            if a.get("srcdoc"):
                self.inline.append(a["srcdoc"])
        elif tag == "a" and a.get("href"):
            self.links.append(self._join(a["href"]))
        elif tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower()
            if "modulepreload" in rel or a.get("as") == "script":
                self.scripts.append(self._join(a["href"]))
            elif any(r in rel for r in ("stylesheet", "preload", "preconnect", "dns-prefetch", "prefetch")):
                self.other.append(self._join(a["href"]))
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh" and "url=" in a.get("content", "").lower():
            self.other.append(self._join(re.split("url=", a["content"], flags=re.I)[1].strip("\"' ")))
        for k, v in a.items():
            if k.startswith("on") and v:
                self.inline.append(v)

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag):
        if tag == "script":
            self._end_script()

    def _end_script(self):
        if self._script is not None:
            text = "".join(self._script)
            if text.strip():
                self.inline.append(text)
            self._script = None


def unwrap(code, depth=2):
    """Return the code plus versions with simple disguises removed."""
    seen, layer = {code}, [code]
    for _ in range(depth):
        new = []
        for text in layer:
            plain = re.sub(r"\\x([0-9a-f]{2})|\\u\{?([0-9a-f]{4})\}?",
                           lambda m: chr(int(m[1] or m[2], 16)), text, flags=re.I)
            plain = plain.replace("\\/", "/")
            plain = re.sub(r"([\"'`])\s*\+\s*([\"'`])", "", plain)
            new.append(plain)
            if "%" in text:
                new.append(unquote(plain))
            for m in re.finditer(r"fromCharCode\(([\d\s,x a-f]{6,})\)", text, re.I):
                try:
                    new.append("".join(chr(int(n, 0)) for n in m[1].split(",") if n.strip()))
                except (ValueError, OverflowError):
                    pass
            for m in re.finditer(r"[\"'`]([A-Za-z0-9+/_-]{12,}={0,2})[\"'`]", text):
                raw = m[1].rstrip("=").replace("-", "+").replace("_", "/")
                try:
                    decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("ascii")
                except (binascii.Error, ValueError):
                    continue
                if decoded.isprintable() or "\n" in decoded:
                    new.append(decoded)
            if "reverse()" in text:
                new.append(text[::-1])
        layer = [t for t in dict.fromkeys(new) if t and t not in seen]
        seen.update(layer)
        if not layer:
            break
    return list(seen)


def check_code(code, where, indicators, own_site, trusted=False):
    """Check one script. `trusted` skips the pattern rules but never the lists."""
    findings = []
    versions = unwrap(code)
    for text in versions:
        for name in {m[0].lower() for m in HOST.finditer(text)}:
            hit = indicators.host(name)
            if hit and site_of(name) != own_site:
                findings.append(listed(hit, name, where, "mentioned in code"))
        for value, item in indicators.urls.items():
            if value.split("://")[-1] in text.lower():
                findings.append(listed(item, value, where, "mentioned in code"))
        for pattern, label in KIT_MARKERS:
            if pattern.search(text):
                findings.append(Finding(MATCH, "kit marker", label, where))
    if not trusted:
        for text in versions:
            traits = set()
            for m in CREATES_FRAME.finditer(text):
                window = text[max(0, m.start() - 300):m.end() + 700]
                traits = {name for name, p in HIDING.items() if p.search(window)}
                if len(traits) >= 2:
                    break
            if len(traits) >= 2:
                findings.append(Finding(REVIEW, "hidden frame", f"script creates a frame that is {' and '.join(sorted(traits))}", where))
                break
        if any("x-safari-https://" in t for t in versions):
            findings.append(Finding(REVIEW, "browser switch", "script pushes iPhone visitors from another browser into Safari", where))
    return list(dict.fromkeys(findings))


def listed(indicator, name, where, how):
    if indicator.confirmed:
        return Finding(MATCH, "listed address", f"{name} {how}: {indicator.evidence}", where, indicator.source)
    return Finding(REVIEW, "linked address", f"{name} {how}. It appears in incident records, but its role is not established: {indicator.evidence}", where, indicator.source)


def check_hash(body, where, indicators):
    hit = indicators.hashes.get(hashlib.sha256(body).hexdigest())
    return [Finding(MATCH, "listed file", f"file is identical to a known kit file: {hit.evidence}", where, hit.source)] if hit else []


def check_page(page, url, indicators):
    """Check addresses, frames and inline scripts of a parsed page."""
    own = site_of(host_of(url))
    findings = []
    loads = [(u, "loaded as a script") for u in page.scripts] + [(u, "loaded as a frame") for u, _ in page.frames if u]
    loads += [(u, "loaded by the page") for u in page.other]
    for address, how in loads:
        host = host_of(address)
        hit = indicators.url(address)
        if hit:
            findings.append(listed(hit, host, url, how))
        elif host and site_of(host) != own and (brand := lookalike(host)):
            findings.append(Finding(REVIEW, "lookalike domain", f"{host} resembles {brand} but is not one of its known domains", url))
    for address, attrs in page.frames:
        host = host_of(address)
        if not host or site_of(host) == own or site_of(host) in TRUSTED:
            continue
        style = attrs.get("style", "") + ";" + ";".join(f"{k}:{attrs[k]}" for k in ("width", "height") if k in attrs)
        traits = sorted(name for name, p in HIDING.items() if p.search(style))
        if traits:
            findings.append(Finding(REVIEW, "hidden frame", f"frame from {host} is {' and '.join(traits)}", url))
    for number, code in enumerate(page.inline, 1):
        findings += check_code(code, f"{url} (inline script {number})", indicators, own)
    return list(dict.fromkeys(findings))
