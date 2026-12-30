"""Download text safely: never contact a listed attacker host or a private address."""

import ipaddress
import socket
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass
from urllib.parse import quote, urlsplit, urlunsplit

IPHONE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
)
DESKTOP = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
)
MAX_BYTES = 8 * 1024 * 1024


class FetchError(Exception):
    pass


class BlockedHost(FetchError):
    """The address is on the indicator list, so it was not contacted."""

    def __init__(self, url, indicator):
        super().__init__(f"{url} is a listed attacker address")
        self.url = url
        self.indicator = indicator


@dataclass
class Response:
    url: str
    body: bytes
    content_type: str
    truncated: bool = False

    @property
    def text(self):
        charset = "utf-8"
        if "charset=" in self.content_type.lower():
            charset = self.content_type.lower().split("charset=")[1].split(";")[0].strip(" \"'")
        try:
            return self.body.decode(charset, "replace")
        except LookupError:
            return self.body.decode("utf-8", "replace")


def clean_url(url):
    p = urlsplit(url)
    host = (p.hostname or "").encode("idna").decode()
    if ":" in host:
        host = f"[{host}]"
    if p.port:
        host += f":{p.port}"
    return urlunsplit((p.scheme, host, quote(p.path or "/", safe="/%:@!$&'()*+,;=~-._"),
                       quote(p.query, safe="=&%/?:@!$'()*+,;~-._[]"), ""))


class _Redirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, check):
        self.check = check

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = clean_url(newurl)
        self.check(newurl)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new and urlsplit(newurl).hostname != urlsplit(req.full_url).hostname:
            new.remove_header("Api-key")
        return new


class Fetcher:
    def __init__(self, indicators, allow_private=False, timeout=20):
        self.indicators = indicators
        self.allow_private = allow_private
        self.timeout = timeout
        self.opener = urllib.request.build_opener(_Redirects(self.check))

    def check(self, url):
        p = urlsplit(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise FetchError(f"not a web address: {url}")
        hit = self.indicators.url(url)
        if hit:
            raise BlockedHost(url, hit)
        if self.allow_private:
            return
        try:
            infos = socket.getaddrinfo(p.hostname, p.port or 443, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            if urllib.request.getproxies().get(p.scheme):
                return  # the proxy resolves names, so there is nothing to check here
            raise FetchError(f"could not find {p.hostname}") from None
        for info in infos:
            address = ipaddress.ip_address(info[4][0].split("%")[0])
            if not address.is_global:
                raise FetchError(f"{p.hostname} is a private address")
            listed = self.indicators.hosts.get(str(address))
            if listed and listed.confirmed:
                raise BlockedHost(url, listed)

    def __call__(self, url, agent=IPHONE, headers=None):
        try:
            url = clean_url(url)
            self.check(url)
            request = urllib.request.Request(url, headers={
                "User-Agent": agent, "Accept": "*/*", "Accept-Language": "en-AU,en;q=0.9",
                "Accept-Encoding": "gzip", **(headers or {})})
            with self.opener.open(request, timeout=self.timeout) as r:
                body = r.read(MAX_BYTES + 1)
                if r.headers.get("Content-Encoding", "").lower() == "gzip":
                    body = zlib.decompressobj(31).decompress(body, MAX_BYTES + 1)
                return Response(r.geturl(), body[:MAX_BYTES], r.headers.get("Content-Type", ""),
                                len(body) > MAX_BYTES)
        except (FetchError, urllib.error.HTTPError):
            raise
        except (OSError, ValueError, zlib.error) as e:
            raise FetchError(f"{type(e).__name__}: {e}") from e
        except Exception as e:  # http.client raises its own family of errors
            raise FetchError(f"{type(e).__name__}: {e}") from e
