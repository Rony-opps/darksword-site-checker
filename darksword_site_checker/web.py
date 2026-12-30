"""Public web page for the checker: a visitor enters an address and gets the result.

Run it with `python -m darksword_site_checker.web`. Settings (environment variables):
  PORT              port to listen on (default 8080; Cloud Run sets it)
  CONTACT_URL       where the "talk to a person" button goes
  TURNSTILE_SITE_KEY, TURNSTILE_SECRET   optional Cloudflare Turnstile bot check
  SCANS_PER_VISITOR scans per visitor per hour (default 5)
  SCANS_PER_DAY     scans per day for everyone together (default 100)

Limits are kept in memory, so run exactly one instance.
"""

import html
import http.client
import ipaddress
import json
import os
import re
import resource
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .cli import as_dict, defang, printable
from .fetch import BlockedHost, Fetcher, FetchError, _Redirects
from .indicators import Indicators, cache_dir, update
from .scan import scan

PAGES, SCRIPTS = 3, 40
TIME_LIMIT = 40        # seconds of fetching, after which the report says what was missed
HARD_LIMIT = 60        # seconds until the scan process is killed
MEMORY = 768 * 1024 * 1024
MAX_BYTES = 2 * 1024 * 1024
AT_ONCE = 3            # scans running at the same time
CACHE_SECONDS = 600    # a repeat check of the same site gets the same answer
REFRESH_SECONDS = 12 * 3600
PAGE = Path(__file__).parent / "data" / "page.html"
HOSTNAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})")
# Address ranges that wrap an IPv4 address, so they could lead back to a private one.
WRAPPERS = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96")]


class BadAddress(ValueError):
    pass


# ---------------------------------------------------------------- safe fetching

def public_address(text):
    """True only for an ordinary address on the public internet."""
    address = ipaddress.ip_address(text.split("%")[0])
    address = getattr(address, "ipv4_mapped", None) or address
    if address.version == 6 and any(address in n for n in WRAPPERS):
        return False
    return address.is_global and not address.is_multicast and not address.is_reserved


class PublicFetcher(Fetcher):
    """A fetcher that is safe to offer to strangers.

    The name is looked up once per connection, every answer must be public, and the
    connection goes to that same answer. A DNS server that changes its answer between
    the check and the connection (DNS rebinding) therefore gains nothing.
    """

    def __init__(self, indicators, time_limit=TIME_LIMIT):
        super().__init__(indicators, timeout=8)
        self.deadline = time.monotonic() + time_limit
        connect = self._connect

        class Plain(http.client.HTTPConnection):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._create_connection = connect

        class Secure(http.client.HTTPSConnection):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._create_connection = connect

        class PlainHandler(urllib.request.HTTPHandler):
            def http_open(self, request):
                return self.do_open(Plain, request)

        class SecureHandler(urllib.request.HTTPSHandler):
            def https_open(self, request):
                return self.do_open(Secure, request, context=self._context)

        # Built by hand: no proxy, file, ftp or data handlers.
        self.opener = urllib.request.OpenerDirector()
        for handler in (PlainHandler(), SecureHandler(), _Redirects(self.check),
                        urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
            self.opener.add_handler(handler)

    def check(self, url):
        """Runs before every request and every redirect. _connect checks the address itself."""
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise FetchError("not a web address")
        try:
            port = parts.port
        except ValueError:
            raise FetchError("not a web address") from None
        if port not in (None, 80, 443):
            raise FetchError("uses an unusual port")
        if parts.username or parts.password:
            raise FetchError("contains a user name or password")
        hit = self.indicators.url(url)
        if hit:
            raise BlockedHost(url, hit)

    def _connect(self, target, timeout=None, source_address=None):
        host, port = target
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            raise FetchError(f"could not find {host}") from None
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
        for address in addresses:
            if not public_address(address):
                raise FetchError(f"{host} does not lead to a public address")
            listed = self.indicators.hosts.get(address)
            if listed and listed.confirmed:
                raise BlockedHost(f"https://{host}/", listed)
        error = OSError("no address")
        for address in addresses[:2]:
            try:
                return socket.create_connection((address, port), self.timeout)
            except OSError as e:
                error = e
        raise error

    def __call__(self, url, agent=None, headers=None):
        if time.monotonic() > self.deadline:
            raise FetchError("time limit reached")
        return super().__call__(url, *([agent] if agent else []), headers=headers)


# ------------------------------------------------- the scan, in its own process

def clean_target(text):
    """Turn what a visitor typed into a safe start address, or raise BadAddress."""
    text = (text or "").strip()
    if not text or len(text) > 300 or not text.isprintable() or re.search(r"[\s\\<>\"']", text):
        raise BadAddress
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urllib.parse.urlsplit(text)
        host, port = parts.hostname or "", parts.port
        host = host.rstrip(".").encode("idna").decode().lower()
    except (ValueError, UnicodeError):
        raise BadAddress from None
    if parts.scheme.lower() not in ("http", "https") or parts.username or parts.password:
        raise BadAddress
    if port not in (None, 80, 443) or not HOSTNAME.fullmatch(host):
        raise BadAddress
    # The query is dropped, so the service cannot be used to send crafted requests to others.
    return urllib.parse.urlunsplit((parts.scheme.lower(), host, parts.path or "/", "", ""))


def report(result):
    """What the visitor sees. Addresses are broken up so nobody opens one by accident."""
    data = as_dict(result)

    def tidy(text, limit=240):
        text = re.sub(r"\[\.\](js|txt|html|php)\b", r".\1", printable(defang(str(text))))
        return text if len(text) <= limit else text[:limit] + "…"

    findings = sorted(data["findings"], key=lambda f: f["level"])
    return {
        "site": urllib.parse.urlsplit(result.site).hostname or "", "verdict": data["verdict"],
        "findings": [{"level": f["level"], "kind": f["kind"], "detail": tidy(f["detail"], 400), "where": tidy(f["where"]),
                      "source": f["source"] if f["source"].startswith("https://") else ""} for f in findings[:25]],
        "more_findings": max(0, len(findings) - 25),
        "pages": len(data["pages"]), "scripts": data["scripts_checked"],
        "not_checked": [{"address": tidy(n["address"], 120), "reason": tidy(n["reason"], 120)} for n in data["not_checked"][:15]],
        "not_checked_count": len(data["not_checked"]),
    }


def worker():
    """Child process: read an address from stdin, print the report. Page content is hostile,
    so this process has hard limits on memory and processor time."""
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (HARD_LIMIT, HARD_LIMIT))
    from . import fetch as fetch_module
    fetch_module.MAX_BYTES = MAX_BYTES
    indicators = Indicators.load()
    result = scan(sys.stdin.read(), PublicFetcher(indicators), indicators, PAGES, SCRIPTS, delay=0.5)
    print(json.dumps(report(result)))


def run_scan(target):
    keep = {k: os.environ[k] for k in ("PATH", "HOME", "XDG_CACHE_HOME", "PYTHONPATH", "SSL_CERT_FILE") if k in os.environ}
    try:
        done = subprocess.run([sys.executable, "-m", "darksword_site_checker.web", "--worker"], input=target,
                              capture_output=True, text=True, timeout=HARD_LIMIT, env=keep)
    except subprocess.TimeoutExpired:
        return None
    if done.returncode != 0:
        print("scan process failed:", done.stderr.strip().splitlines()[-1:] or done.returncode, file=sys.stderr, flush=True)
        return None
    return json.loads(done.stdout)


# ---------------------------------------------------------------------- limits

class Limits:
    def __init__(self, per_visitor, per_day, now=time.time):
        self.per_visitor, self.per_day, self.now = per_visitor, per_day, now
        self.lock = threading.Lock()
        self.visitors, self.today = OrderedDict(), deque()

    @staticmethod
    def _trim(times, oldest):
        while times and times[0] < oldest:
            times.popleft()

    def take(self, visitor):
        """Count one scan. Returns None, or the reason for refusing it."""
        now = self.now()
        with self.lock:
            self._trim(self.today, now - 86400)
            if len(self.today) >= self.per_day:
                return "daily"
            times = self.visitors.setdefault(visitor, deque())
            self.visitors.move_to_end(visitor)
            self._trim(times, now - 3600)
            if len(times) >= self.per_visitor:
                return "visitor"
            times.append(now)
            self.today.append(now)
            while len(self.visitors) > 5000:
                self.visitors.popitem(last=False)
        return None


class Cache:
    def __init__(self, seconds=CACHE_SECONDS, size=200, now=time.time):
        self.seconds, self.size, self.now = seconds, size, now
        self.items, self.lock = OrderedDict(), threading.Lock()

    def get(self, key):
        with self.lock:
            when, value = self.items.get(key, (0, None))
            return value if self.now() - when < self.seconds else None

    def put(self, key, value):
        with self.lock:
            self.items[key] = (self.now(), value)
            self.items.move_to_end(key)
            while len(self.items) > self.size:
                self.items.popitem(last=False)


def visitor_key(header, peer):
    """The visitor's network address. Google appends the real one last, and anything
    before it can be made up by the visitor. IPv6 is grouped by /64, one household."""
    text = (header or "").split(",")[-1].strip() or peer
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return peer
    return str(ipaddress.ip_network(f"{address}/64", strict=False)) if address.version == 6 else str(address)


# ------------------------------------------------------------------ web server

class App:
    def __init__(self, env=os.environ, scanner=run_scan):
        self.scanner = scanner
        self.limits = Limits(int(env.get("SCANS_PER_VISITOR", 5)), int(env.get("SCANS_PER_DAY", 100)))
        self.cache = Cache()
        self.slots = threading.BoundedSemaphore(AT_ONCE)
        self.site_key, self.secret = env.get("TURNSTILE_SITE_KEY", ""), env.get("TURNSTILE_SECRET", "")
        contact = env.get("CONTACT_URL", "https://skruzny.com/book-a-free-call")
        page = PAGE.read_text("utf-8")
        self.page = (page.replace("{{CONTACT_URL}}", html.escape(contact, quote=True))
                     .replace("{{SITE_KEY}}", html.escape(self.site_key, quote=True))).encode()
        self.refreshed, self.refresh_lock = 0.0, threading.Lock()

    def refresh(self):
        """Get the latest attacker lists twice a day. If that fails, keep the lists we have."""
        with self.refresh_lock:
            if time.time() - self.refreshed < REFRESH_SECONDS:
                return
            try:
                update(Fetcher(Indicators.load(), timeout=10))
                self.refreshed = time.time()
            except Exception as e:
                print(f"could not update the lists: {type(e).__name__}", file=sys.stderr, flush=True)
                self.refreshed = time.time() - REFRESH_SECONDS + 900  # try again in 15 minutes

    def human(self, token):
        if not self.secret:
            return True
        if not token or len(token) > 2048:
            return False
        body = urllib.parse.urlencode({"secret": self.secret, "response": token}).encode()
        try:
            with urllib.request.urlopen("https://challenges.cloudflare.com/turnstile/v0/siteverify", body, timeout=8) as r:
                return json.load(r).get("success") is True
        except (OSError, ValueError):
            return False

    def check(self, data, visitor):
        """Returns (HTTP status, answer)."""
        try:
            target = clean_target(data.get("url") if isinstance(data.get("url"), str) else "")
        except BadAddress:
            return 400, {"error": "Please enter a public website address, such as example.com.au."}
        token = data.get("token")
        if not self.human(token if isinstance(token, str) else ""):
            return 403, {"error": "The bot check did not pass. Reload the page and try again."}
        known = self.cache.get(target)
        if known:
            return 200, known
        if not self.slots.acquire(blocking=False):
            return 503, {"error": "The checker is busy. Please try again in a minute."}
        try:
            refused = self.limits.take(visitor)
            if refused == "daily":
                return 429, {"error": "The checker has reached its limit for today. Please try again tomorrow."}
            if refused:
                return 429, {"error": "You have reached the hourly limit. Please try again in an hour."}
            self.refresh()
            answer = self.scanner(target)
        finally:
            self.slots.release()
        if answer is None:
            return 504, {"error": "The check could not finish, so there is no result for this site. This says nothing about whether it is safe."}
        self.cache.put(target, answer)
        return 200, answer


def handler(app):
    policy = ("default-src 'none'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; "
              "script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com")

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version, timeout = "site-checker", "", 20

        def reply(self, status, body, kind):
            self.send_response(status)
            for name, value in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                                "Content-Security-Policy": policy, "X-Content-Type-Options": "nosniff",
                                "Referrer-Policy": "no-referrer"}.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def json(self, status, value):
            self.reply(status, json.dumps(value).encode(), "application/json")

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/":
                self.reply(200, app.page, "text/html; charset=utf-8")
            elif path == "/page.js":
                self.reply(200, PAGE.with_name("page.js").read_bytes(), "text/javascript; charset=utf-8")
            else:
                self.reply(404, b"Not found", "text/plain")

        do_HEAD = do_GET

        def do_POST(self):
            if self.path != "/check":
                return self.reply(404, b"Not found", "text/plain")
            # A JSON type means another website cannot make its visitors' browsers send this.
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self.json(415, {"error": "Please use the form."})
            size = self.headers.get("Content-Length", "")
            if not size.isdigit() or int(size) > 8192:
                return self.json(413, {"error": "That request is too large."})
            try:
                data = json.loads(self.rfile.read(int(size)))
                assert isinstance(data, dict)
            except (ValueError, AssertionError, RecursionError):
                return self.json(400, {"error": "Please use the form."})
            self.json(*app.check(data, visitor_key(self.headers.get("X-Forwarded-For"), self.client_address[0])))

        def log_message(self, *args):
            pass  # do not record which sites people check

    return Handler


def main():
    if "--worker" in sys.argv:
        return worker()
    os.environ.setdefault("XDG_CACHE_HOME", str(cache_dir().parent))
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", 8080))), handler(App()))
    server.daemon_threads = True
    print("listening on", server.server_address[1], flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
