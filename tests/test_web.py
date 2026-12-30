"""Tests for the public web page, mainly that strangers cannot misuse it."""

import json
import socket
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from unittest import mock

from darksword_site_checker import web
from darksword_site_checker.fetch import BlockedHost, FetchError
from darksword_site_checker.indicators import Indicators
from darksword_site_checker.scan import scan

IND = Indicators.load(cache="/nonexistent")
REAL_LOOKUP = socket.getaddrinfo


def answers(*ips):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 80)) for ip in ips]


class Targets(unittest.TestCase):
    def test_accepts_ordinary_addresses(self):
        for typed, want in {
            "example.com.au": "https://example.com.au/", " HTTP://Example.com/shop?x=1#a ": "http://example.com/shop",
            "https://www.example.com:443/": "https://www.example.com/", "bücher.example": "https://xn--bcher-kva.example/",
        }.items():
            self.assertEqual(web.clean_target(typed), want)

    def test_refuses_everything_else(self):
        for typed in ("", "localhost", "127.0.0.1", "http://169.254.169.254/computeMetadata/v1/", "http://[::1]/", "2130706433",
                      "0x7f.1", "http://127.1/", "file:///etc/passwd", "ftp://example.com", "javascript:alert(1)", "example.com:22",
                      "https://user:pw@example.com", "exa mple.com", "example.com\r\nHost: x", "http://example.com\\@127.0.0.1/",
                      "a" * 400 + ".com", "https://example.com:99999", "http://[bad"):
            with self.subTest(typed), self.assertRaises(web.BadAddress):
                web.clean_target(typed)


class PrivateAddresses(unittest.TestCase):
    def test_only_public_addresses_pass(self):
        for ip in ("8.8.8.8", "2606:4700::1111"):
            self.assertTrue(web.public_address(ip), ip)
        for ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                   "255.255.255.255", "::1", "::", "fe80::1%eth0", "fd00::1", "fd20:ce::254", "ff02::1", "::ffff:169.254.169.254",
                   "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "::127.0.0.1"):
            self.assertFalse(web.public_address(ip), ip)

    def test_name_that_leads_to_a_private_address(self):
        for ips in (["169.254.169.254"], ["8.8.8.8", "10.0.0.1"], ["::ffff:127.0.0.1"]):
            with mock.patch("socket.getaddrinfo", return_value=answers(*ips)), mock.patch("socket.create_connection") as connect:
                for scheme in ("http", "https"):
                    with self.assertRaises(FetchError):
                        web.PublicFetcher(IND)(f"{scheme}://innocent.example/")
                connect.assert_not_called()

    def test_connects_to_the_address_that_was_checked(self):
        """DNS rebinding: public answer first, private answer after that."""
        lookups = mock.Mock(side_effect=[answers("8.8.8.8"), answers("127.0.0.1")])
        with mock.patch("socket.getaddrinfo", lookups), mock.patch("socket.create_connection", side_effect=OSError("stop")) as connect:
            with self.assertRaises(FetchError):
                web.PublicFetcher(IND)("http://rebind.example/")
        self.assertEqual([c.args[0][0] for c in connect.call_args_list], ["8.8.8.8"])

    def test_listed_ip_is_not_contacted(self):
        ip = next(v for v, i in IND.hosts.items() if i.confirmed and v.replace(".", "").isdigit())
        with mock.patch("socket.getaddrinfo", return_value=answers(ip)), mock.patch("socket.create_connection") as connect:
            with self.assertRaises(BlockedHost):
                web.PublicFetcher(IND)("http://innocent.example/")
        connect.assert_not_called()

    def test_ignores_proxy_settings(self):
        with mock.patch.dict("os.environ", {"http_proxy": "http://127.0.0.1:9"}), \
                mock.patch("socket.getaddrinfo", return_value=answers("8.8.8.8")), \
                mock.patch("socket.create_connection", side_effect=OSError("stop")) as connect:
            with self.assertRaises(FetchError):
                web.PublicFetcher(IND)("http://shop.example/")
        self.assertEqual(connect.call_args.args[0], ("8.8.8.8", 80))


class Site(BaseHTTPRequestHandler):
    routes = {}
    asked = []

    def do_GET(self):
        Site.asked.append((self.headers["Host"], self.path))
        status, headers, body = Site.routes.get(self.path, (404, {}, b""))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class RealRequests(unittest.TestCase):
    """Real HTTP to a local server that stands in for the public address 8.8.8.8."""

    def setUp(self):
        server = HTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        Site.asked = []
        self.names = {"shop.example": "8.8.8.8", "metadata.example": "169.254.169.254"}
        self.contacted = []

        def lookup(host, *a, **k):
            return answers(self.names[host])

        def connect(address, *a, **k):
            self.contacted.append(address)
            s = socket.socket()
            s.connect(("127.0.0.1", server.server_port))
            return s
        for name, new in (("socket.getaddrinfo", lookup), ("socket.create_connection", connect)):
            p = mock.patch(name, new)
            p.start()
            self.addCleanup(p.stop)

    def scan(self, routes):
        Site.routes = routes
        return scan("http://shop.example/", web.PublicFetcher(IND), IND, 3, 40, 0)

    def test_infected_page(self):
        result = self.scan({"/": (200, {"Content-Type": "text/html"}, b'<script src="https://googlefonts.cc/pv.js"></script>')})
        shown = web.report(result)
        self.assertEqual(shown["verdict"], "match")
        self.assertNotIn("googlefonts.cc", json.dumps(shown["findings"]).replace(shown["findings"][0]["source"], ""))
        self.assertEqual({a for a, _ in self.contacted}, {"8.8.8.8"})

    def test_redirects_to_forbidden_places(self):
        for place in ("http://metadata.example/computeMetadata/v1/", "http://169.254.169.254/", "http://127.0.0.1/", "http://shop.example:22/",
                      "file:///etc/passwd", "ftp://shop.example/"):
            with self.subTest(place):
                self.contacted.clear()
                Site.asked.clear()
                self.names.update({"169.254.169.254": "169.254.169.254", "127.0.0.1": "127.0.0.1"})
                result = self.scan({"/": (302, {"Location": place}, b"")})
                self.assertEqual(result.verdict, "not-checked")
                self.assertEqual(Site.asked, [("shop.example", "/")])  # it did reach the redirect
                self.assertEqual(self.contacted, [("8.8.8.8", 80)])

    def test_scripts_from_forbidden_places(self):
        page = b'<script src="http://metadata.example/x.js"></script><script src="http://shop.example:8080/y.js"></script>'
        result = self.scan({"/": (200, {"Content-Type": "text/html"}, page)})
        self.assertEqual(result.verdict, "nothing-found")
        self.assertEqual(result.scripts, 0)
        self.assertEqual(set(self.contacted), {("8.8.8.8", 80)})

    def test_time_limit_is_reported(self):
        Site.routes = {"/": (200, {"Content-Type": "text/html"}, b"hello")}
        result = scan("http://shop.example/", web.PublicFetcher(IND, time_limit=-1), IND, 3, 40, 0)
        self.assertIn("time limit reached", result.not_checked[0][1])


class LimitsTest(unittest.TestCase):
    def test_per_visitor_and_per_day(self):
        clock = [1000.0]
        limits = web.Limits(2, 3, now=lambda: clock[0])
        self.assertEqual([limits.take("a"), limits.take("a"), limits.take("a")], [None, None, "visitor"])
        self.assertEqual([limits.take("b"), limits.take("c")], [None, "daily"])
        clock[0] += 86401
        self.assertIsNone(limits.take("a"))

    def test_visitor_cannot_fake_an_address(self):
        self.assertEqual(web.visitor_key("1.1.1.1, 203.0.113.9", "10.0.0.1"), "203.0.113.9")
        self.assertEqual(web.visitor_key("2001:db8:1:2:3::4", ""), "2001:db8:1:2::/64")
        self.assertEqual(web.visitor_key("nonsense", "10.0.0.1"), "10.0.0.1")


class Server(unittest.TestCase):
    def setUp(self):
        self.scanned = []

        def scanner(target):
            self.scanned.append(target)
            return None if "slow" in target else {"site": target, "verdict": "nothing-found"}
        self.app = web.App({"SCANS_PER_VISITOR": "2"}, scanner)
        self.app.refresh = lambda: None
        server = ThreadingHTTPServer(("127.0.0.1", 0), web.handler(self.app))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}"

    def ask(self, body, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        request = urllib.request.Request(self.base + "/check", data, {"Content-Type": kind})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_scan_cache_and_limit(self):
        self.assertEqual(self.ask({"url": "one.example"})[0], 200)
        self.assertEqual(self.ask({"url": "one.example"})[0], 200)
        self.assertEqual(self.scanned, ["https://one.example/"])
        self.assertEqual(self.ask({"url": "two.example"})[0], 200)
        self.assertEqual(self.ask({"url": "three.example"})[0], 429)

    def test_failed_scan_is_not_a_clean_result(self):
        status, answer = self.ask({"url": "slow.example"})
        self.assertEqual(status, 504)
        self.assertNotIn("verdict", answer)

    def test_bad_requests(self):
        self.assertEqual(self.ask({"url": "http://127.0.0.1/"})[0], 400)
        self.assertEqual(self.ask({"url": ["x"]})[0], 400)
        self.assertEqual(self.ask(b"[1]")[0], 400)
        self.assertEqual(self.ask(b"{")[0], 400)
        self.assertEqual(self.ask(b"x" * 9000)[0], 413)
        self.assertEqual(self.ask({"url": "one.example"}, "text/plain")[0], 415)
        self.assertEqual(self.scanned, [])

    def test_busy(self):
        for _ in range(web.AT_ONCE):
            self.app.slots.acquire()
        self.assertEqual(self.ask({"url": "one.example"})[0], 503)

    def test_bot_check_when_switched_on(self):
        self.app.secret = "s"
        self.assertEqual(self.ask({"url": "one.example"})[0], 403)
        self.assertEqual(self.scanned, [])


if __name__ == "__main__":
    unittest.main()
