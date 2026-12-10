"""external-resources-scanner: analysis, guard, blocklist and the scan through a
fake crawl. No browser, no network; example.com and documentation addresses only."""

import json
import socket
import unittest

from .helpers import execute, load_scanner

mod = load_scanner("external-resources-scanner")

import extres_analysis as analysis  # noqa: E402  (scan.py put its directory on sys.path)
import extres_crawl as crawl  # noqa: E402
import extres_guard as guard  # noqa: E402

PSL = analysis.PublicSuffixList("""
// comment
com
uk
co.uk
*.ck
!www.ck
github.io
""".splitlines())
TARGET = "example.com"
OPTS = {"https": True, "port": 443, "max_pages": 20, "max_depth": 2, "timeout": 5, "total_timeout": 30,
        "user_agent": "t", "no_sandbox": True, "allow_private": False, "blocklist_dir": "/nonexistent"}


def res(page, url, rtype, **kw):
    return analysis.describe_resource(page, url, rtype, "example.com", PSL, **kw)


def page(url, resources, status=200, depth=0):
    return {"url": analysis.strip_url(url), "status": status, "depth": depth, "resources": resources}


class UrlTest(unittest.TestCase):
    def test_strip_url_drops_userinfo_query_and_fragment(self):
        self.assertEqual(analysis.strip_url("https://user:pw@CDN.example.net:443/a/b.js?token=abc#x"),
                         "https://cdn.example.net/a/b.js")
        self.assertEqual(analysis.strip_url("http://example.com:8080"), "http://example.com:8080/")
        self.assertEqual(analysis.strip_url("data:text/plain,hi"), "")

    def test_origin_defaults(self):
        self.assertEqual(analysis.split_origin("https://example.com/x"), ("https", "example.com", 443))
        self.assertIsNone(analysis.split_origin("ftp://example.com/"))
        self.assertEqual(analysis.origin_string("http", "example.com", 8080), "http://example.com:8080")


class PublicSuffixTest(unittest.TestCase):
    def test_registrable_domains(self):
        r = PSL.registrable_domain
        self.assertEqual(r("www.example.com"), "example.com")
        self.assertEqual(r("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(r("a.github.io"), "a.github.io")
        self.assertEqual(r("x.foo.ck"), "x.foo.ck")      # wildcard rule *.ck
        self.assertEqual(r("www.ck"), "www.ck")           # exception rule
        self.assertEqual(r("co.uk"), "co.uk")             # a suffix itself
        self.assertEqual(r("192.0.2.7"), "192.0.2.7")
        self.assertEqual(r("localhost"), "localhost")

    def test_third_party_is_a_different_registrable_domain(self):
        self.assertFalse(res("https://example.com/", "https://static.example.com/a.js", "script")["third_party"])
        self.assertTrue(res("https://example.com/", "https://cdn.example.net/a.js", "script")["third_party"])


class MixedContentTest(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(res("https://example.com/", "http://cdn.example.net/a.js", "script")["mixed"], "active")
        self.assertEqual(res("https://example.com/", "http://cdn.example.net/f.woff", "font")["mixed"], "active")
        self.assertEqual(res("https://example.com/", "http://cdn.example.net/a.png", "image")["mixed"], "passive")
        self.assertIsNone(res("https://example.com/", "https://cdn.example.net/a.js", "script")["mixed"])
        self.assertIsNone(res("http://example.com/", "http://cdn.example.net/a.js", "script")["mixed"])


class MergeTest(unittest.TestCase):
    def test_dom_adds_sri_and_blocked_resources(self):
        network = [{"url": "https://cdn.example.net/a.js?v=secret", "type": "script", "status": 200, "size": 10,
                    "initiator": "https://example.com/"},
                   {"url": "data:image/png;base64,AAAA", "type": "image"}]
        dom = [{"url": "https://cdn.example.net/a.js?v=secret", "type": "script", "integrity": True, "crossorigin": "anonymous"},
               {"url": "http://old.example.net/b.js", "type": "script", "integrity": False}]
        merged = analysis.merge_resources(network, dom, "https://example.com/", "example.com", PSL)
        by_url = {r["url"]: r for r in merged}
        self.assertEqual(len(merged), 2)
        a = by_url["https://cdn.example.net/a.js"]
        self.assertEqual((a["sri"], a["crossorigin"], a["status"], a["observed"]), (True, "anonymous", 200, ["network", "dom"]))
        b = by_url["http://old.example.net/b.js"]
        self.assertEqual((b["sri"], b["mixed"], b["observed"]), (False, "active", ["dom"]))
        self.assertNotIn("secret", json.dumps(merged))

    def test_network_only_script_has_unknown_sri(self):
        merged = analysis.merge_resources([{"url": "https://cdn.example.net/a.js", "type": "script"}], [],
                                          "https://example.com/", "example.com", PSL)
        self.assertIsNone(merged[0]["sri"])


class SummaryTest(unittest.TestCase):
    def setUp(self):
        p = "https://example.com/"
        self.pages = [
            page(p, [
                res(p, "https://cdn.example.net/a.js", "script", sri=False),
                res(p, "https://cdn.example.net/b.js", "script", sri=True),
                res(p, "https://static.example.com/c.css", "style", sri=False),
                res(p, "http://old.example.net/d.js", "script", sri=False),
                res(p, "http://img.example.org/e.png", "image"),
                res(p, "https://ads.example.org/frame", "iframe"),
                res(p, "https://bad.polyfill.io/v3/polyfill.min.js", "script", sri=False),
            ]),
            page("https://example.com/about", [res("https://example.com/about", "https://cdn.example.net/a.js", "script", sri=False)], depth=1),
        ]
        self.blocklist = guard.Blocklist()
        self.blocklist.add_lines("curated", ["# c", "polyfill.io", "0.0.0.0 evil.example.org"])
        self.summary = analysis.summarize(self.pages, {}, self.blocklist)

    def by_check(self):
        out = {}
        for f in self.summary["findings"]:
            out.setdefault(f["check_id"], []).append(f)
        return out

    def test_one_finding_per_origin_and_check(self):
        out = self.by_check()
        self.assertEqual(sorted(f["host"] for f in out["SAMMA-EXTRES-THIRD-PARTY-SCRIPT"]),
                         ["bad.polyfill.io", "cdn.example.net", "old.example.net"])
        self.assertEqual([f["host"] for f in out["SAMMA-EXTRES-THIRD-PARTY-IFRAME"]], ["ads.example.org"])
        self.assertEqual([f["host"] for f in out["SAMMA-EXTRES-MIXED-ACTIVE"]], ["old.example.net"])
        self.assertEqual([f["host"] for f in out["SAMMA-EXTRES-MIXED-PASSIVE"]], ["img.example.org"])
        self.assertEqual([f["host"] for f in out["SAMMA-EXTRES-BLOCKLISTED"]], ["bad.polyfill.io"])
        self.assertEqual(sorted(f["host"] for f in out["SAMMA-EXTRES-SRI-MISSING"]),
                         ["bad.polyfill.io", "cdn.example.net", "old.example.net"])

    def test_first_party_resource_is_not_flagged_for_sri(self):
        self.assertNotIn("static.example.com", [f["host"] for f in self.by_check()["SAMMA-EXTRES-SRI-MISSING"]])

    def test_cdn_origin_counts_pages_and_urls_once(self):
        f = [f for f in self.by_check()["SAMMA-EXTRES-THIRD-PARTY-SCRIPT"] if f["host"] == "cdn.example.net"][0]
        self.assertEqual(f["raw"]["page_count"], 2)
        self.assertEqual(f["raw"]["urls"], ["https://cdn.example.net/a.js", "https://cdn.example.net/b.js"])
        self.assertIn("2 pages", f["evidence"])

    def test_cap_per_check_keeps_the_worst_and_counts_the_rest(self):
        p = "https://example.com/"
        many = [res(p, "https://h%d.example.net/s.js" % i, "script") for i in range(40)]
        out = analysis.summarize([page(p, many)], {}, None, max_per_check=25)
        scripts = [f for f in out["findings"] if f["check_id"] == "SAMMA-EXTRES-THIRD-PARTY-SCRIPT"]
        self.assertEqual(len(scripts), 25)
        self.assertEqual(out["dropped"], {"SAMMA-EXTRES-THIRD-PARTY-SCRIPT": 15})

    def test_worst_case_stays_under_the_report_cap(self):
        self.assertLessEqual((len(mod.CHECK_IDS) - 1 + len(mod.JS_VULN_IDS)) * mod.MAX_PER_CHECK + 1, 200)

    def test_inventory_lists_every_origin(self):
        evidence, raw = analysis.inventory(self.pages, self.summary["stats"], {"truncated": ["page cap"]}, {})
        self.assertIn("2 pages crawled", evidence)
        self.assertIn("page cap", evidence)
        self.assertEqual(raw["totals"]["pages"], 2)
        self.assertEqual(len(raw["origins"]), raw["totals"]["origins"])
        self.assertIn("example.net", raw["third_party_domains"])


class GuardTest(unittest.TestCase):
    def resolver(self, mapping):
        def resolve(host, port, family, socktype):
            if host not in mapping:
                raise socket.gaierror("no such host")
            return [(socket.AF_INET, socktype, 6, "", (a, 0)) for a in mapping[host]]
        return resolve

    def test_public_and_private_addresses(self):
        for ip in ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"):
            self.assertTrue(guard.is_public_ip(ip), ip)
        for ip in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.0.1", "100.64.0.1",
                   "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "224.0.0.1", "not-an-ip"):
            self.assertFalse(guard.is_public_ip(ip), ip)

    def test_guard_refuses_private_resolution_and_mixed_answers(self):
        g = guard.HostGuard(resolver=self.resolver({"ok.example.com": ["93.184.216.34"],
                                                    "meta.example.com": ["169.254.169.254"],
                                                    "rebind.example.com": ["93.184.216.34", "10.0.0.5"]}))
        self.assertEqual(g.check("ok.example.com"), ["93.184.216.34"])
        for host in ("meta.example.com", "rebind.example.com", "missing.example.com", "127.0.0.1", "[::1]"):
            with self.assertRaises(guard.BlockedAddress, msg=host):
                g.check(host)
        self.assertFalse(g.allowed("meta.example.com"))

    def test_verdicts_are_cached(self):
        calls = []

        def resolver(host, port, family, socktype):
            calls.append(host)
            return [(socket.AF_INET, socktype, 6, "", ("93.184.216.34", 0))]
        g = guard.HostGuard(resolver=resolver)
        g.check("a.example.com"); g.check("a.example.com")
        self.assertEqual(calls, ["a.example.com"])

    def test_allow_private_is_for_local_tests(self):
        self.assertEqual(guard.HostGuard(allow_private=True).check("127.0.0.1"), ["127.0.0.1"])


class BlocklistTest(unittest.TestCase):
    def test_formats_and_subdomains(self):
        b = guard.Blocklist()
        b.add_lines("feed", ["# comment", "", "Bad.Example.net", "0.0.0.0 hosts.example.net", "*.wild.example.net # c",
                             "localhost", "http://x/y"])
        self.assertEqual(b.match("bad.example.net"), {"list": "feed", "entry": "bad.example.net"})
        self.assertEqual(b.match("cdn.bad.example.net")["entry"], "bad.example.net")
        self.assertTrue(b.match("hosts.example.net"))
        self.assertTrue(b.match("a.wild.example.net"))
        self.assertIsNone(b.match("notbad.example.net"))
        self.assertIsNone(b.match("example.net"))
        self.assertIsNone(b.match("localhost"))

    def test_shipped_list_names_polyfill(self):
        b = guard.Blocklist.load(mod.CURATED_BLOCKLIST)
        self.assertTrue(b.match("cdn.polyfill.io"))
        self.assertIsNone(b.match("example.com"))


class CrawlHelpersTest(unittest.TestCase):
    def test_start_url(self):
        self.assertEqual(crawl.start_url("example.com", True, 443), "https://example.com/")
        self.assertEqual(crawl.start_url("example.com", False, 8080), "http://example.com:8080/")

    def test_links_stay_same_origin_and_dedupe_by_path(self):
        origin = ("https", "example.com", 443)
        seen = {("example.com", "/")}
        links = ["https://example.com/", "https://example.com/a?x=1", "https://example.com/a?x=2#f",
                 "https://other.example.net/b", "http://example.com/c", "https://example.com/file.pdf",
                 "https://sub.example.com/d", "mailto:a@example.com", "https://example.com/b/"]
        self.assertEqual(crawl.crawlable_links(links, origin, seen),
                         ["https://example.com/a?x=1", "https://example.com/b/"])

    def test_robots(self):
        parser, state = crawl.parse_robots(200, "User-agent: *\nDisallow: /private\n")
        self.assertEqual(state, "rules")
        self.assertFalse(parser.can_fetch("samma-io", "https://example.com/private/x"))
        self.assertTrue(parser.can_fetch("samma-io", "https://example.com/open"))
        parser, state = crawl.parse_robots(404, "")
        self.assertTrue(parser.can_fetch("samma-io", "https://example.com/private"))
        parser, state = crawl.parse_robots(503, "")
        self.assertEqual(state, "unreachable")
        self.assertFalse(parser.can_fetch("samma-io", "https://example.com/a"))
        parser, _ = crawl.parse_robots(200, "User-agent: samma-io\nDisallow: /\n")
        self.assertFalse(parser.can_fetch("samma-io", "https://example.com/a"))

    def test_resource_type_mapping(self):
        self.assertEqual(crawl.map_type("document", True), "iframe")
        self.assertEqual(crawl.map_type("stylesheet", False), "style")
        self.assertEqual(crawl.map_type("fetch", False), "xhr")
        self.assertEqual(crawl.map_type("websocket", False), "other")


class SettingsTest(unittest.TestCase):
    def test_defaults_and_clamps(self):
        o = mod.settings({}, cfg={})
        self.assertEqual((o["https"], o["port"], o["max_pages"], o["max_depth"]), (True, 443, 20, 2))
        self.assertFalse(o["no_sandbox"])
        self.assertFalse(o["allow_private"])
        o = mod.settings({"HTTPS": "false", "MAX_PAGES": "9999", "MAX_DEPTH": "-3", "BROWSER_NO_SANDBOX": "1"}, cfg={})
        self.assertEqual((o["port"], o["max_pages"], o["max_depth"], o["no_sandbox"]), (80, 100, 0, True))
        self.assertEqual(mod.settings({"MAX_PAGES": "abc"}, cfg={})["max_pages"], 20)


class ScanTest(unittest.TestCase):
    def fake_crawl(self, pages, info=None):
        seen = {}

        def crawl_(target, opts, host_guard, psl, registrable, **kw):
            seen.update(target=target, registrable=registrable, kw=sorted(kw))
            return {"start_url": "https://example.com/", "pages": pages, "info": info or {"truncated": []}}
        crawl_.seen = seen
        return crawl_

    def run_scan(self, pages, blocklist=None, info=None):
        crawl_ = self.fake_crawl(pages, info)
        code, findings, body = execute("external-resources-scanner", lambda run: mod.scan(
            run, OPTS, crawl_=crawl_, psl=PSL, blocklist=blocklist or guard.Blocklist()))
        return code, findings, body, crawl_

    def test_findings_endpoints_and_severities(self):
        p = "https://example.com/"
        pages = [page(p, [res(p, "http://old.example.net/d.js?session=SECRET", "script", sri=False),
                          res(p, "https://cdn.example.net/x.js", "script", sri=False)])]
        b = guard.Blocklist(); b.add_lines("t", ["cdn.example.net"])
        code, findings, body, crawl_ = self.run_scan(pages, b)
        self.assertEqual((code, body["outcome"]), (0, "succeeded"))
        self.assertEqual(crawl_.seen["registrable"], "example.com")
        sev = {}
        for f in findings:
            sev.setdefault(f["checkId"], set()).add(f["severity"])
        self.assertEqual(sev, {
            "SAMMA-EXTRES-BLOCKLISTED": {"HIGH"}, "SAMMA-EXTRES-MIXED-ACTIVE": {"HIGH"},
            "SAMMA-EXTRES-SRI-MISSING": {"MEDIUM"}, "SAMMA-EXTRES-THIRD-PARTY-SCRIPT": {"INFO"},
            "SAMMA-EXTRES-INVENTORY": {"INFO"}})
        mixed = [f for f in findings if f["checkId"] == "SAMMA-EXTRES-MIXED-ACTIVE"][0]
        self.assertEqual((mixed["endpoint"]["host"], mixed["endpoint"]["port"], mixed["endpoint"]["scheme"]),
                         ("old.example.net", 80, "http"))
        inventory = [f for f in findings if f["checkId"] == "SAMMA-EXTRES-INVENTORY"][0]
        self.assertEqual((inventory["endpoint"]["host"], inventory["endpoint"]["port"]), ("example.com", 443))
        self.assertNotIn("SECRET", json.dumps(findings))

    def test_clean_site_gives_only_the_inventory(self):
        p = "https://example.com/"
        _c, findings, _b, _ = self.run_scan([page(p, [res(p, "https://example.com/a.js", "script", sri=False)])])
        self.assertEqual([f["checkId"] for f in findings], ["SAMMA-EXTRES-INVENTORY"])

    def test_many_origins_stay_under_the_report_cap_and_size(self):
        p = "https://example.com/"
        resources = []
        for i in range(120):
            host = "h%d.example.net" % i
            resources += [res(p, "http://%s/s.js" % host, "script", sri=False), res(p, "http://%s/i.png" % host, "image"),
                          res(p, "https://%s/f" % host, "iframe")]
        _c, findings, _b, _ = self.run_scan([page(p, resources)])
        self.assertLessEqual(len(findings), 200)
        self.assertLessEqual(len(json.dumps(findings)), 256 * 1024)
        inventory = [f for f in findings if f["checkId"] == "SAMMA-EXTRES-INVENTORY"][0]
        self.assertEqual(inventory["raw"]["origins_dropped_from_findings"]["SAMMA-EXTRES-MIXED-ACTIVE"], 120 - mod.MAX_PER_CHECK)

    def test_a_crawl_that_cannot_start_fails_the_run(self):
        def crawl_(*args, **kw):
            raise RuntimeError("start page could not be loaded")
        code, findings, body = execute("external-resources-scanner", lambda run: mod.scan(
            run, OPTS, crawl_=crawl_, psl=PSL, blocklist=guard.Blocklist()))
        self.assertEqual((code, body["outcome"], findings), (1, "failed", []))


if __name__ == "__main__":
    unittest.main()
