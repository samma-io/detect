"""The retire.js pass of external-resources-scanner against a small repository
fixture in the retire.js v4 format. No network; example.com only."""

import hashlib
import json
import unittest

from .helpers import execute, load_scanner

mod = load_scanner("external-resources-scanner")

import extres_retire as retire  # noqa: E402

V = retire.VERSION_PLACEHOLDER
REPO = {
    "jquery": {
        "extractors": {
            "func": ["jQuery.fn.jquery"],
            "uri": ["/(%s)/jquery(\\.min)?\\.js" % V],
            "filename": ["jquery-(%s)(\\.min)?\\.js" % V],
            "filecontent": ["/\\*!? jQuery v(%s)" % V],
            "filecontentreplace": ["/var a=\"(%s)\",b/$1/" % V],
            "hashes": {hashlib.sha1(b"known jquery build").hexdigest(): "1.6.1"},
            "ast": ["//x"],
        },
        "vulnerabilities": [
            {"below": "1.6.3", "severity": "medium",
             "identifiers": {"summary": "XSS with location.hash", "CVE": ["CVE-2011-4969"]},
             "info": ["https://nvd.nist.gov/vuln/detail/CVE-2011-4969"]},
            {"atOrAbove": "1.4.0", "below": "1.12.0", "severity": "medium",
             "identifiers": {"summary": "3rd party CORS request may execute", "CVE": ["CVE-2015-9251"]}},
            {"below": "3.5.0", "severity": "high",
             "identifiers": {"summary": "htmlPrefilter XSS", "CVE": ["CVE-2020-11022", "not-a-cve"]}},
        ],
    },
    "broken": {"extractors": {"filecontent": ["(?<=a{1,2})x"]}, "vulnerabilities": []},
    "lodash": {"extractors": {"filename": ["lodash-(%s)\\.js" % V]},
               "vulnerabilities": [{"below": "4.17.21", "severity": "critical",
                                    "identifiers": {"summary": "Command injection", "CVE": ["CVE-2021-23337"]}}]},
}
repo = retire.Repository(REPO)


class VersionTest(unittest.TestCase):
    def test_compare(self):
        c = retire.compare_versions
        self.assertEqual(c("1.2.3", "1.2.3"), 0)
        self.assertEqual(c("1.2", "1.2.0"), 0)
        self.assertEqual(c("1.10.0", "1.9.9"), 1)
        self.assertEqual(c("1.9.0b1", "1.9.0"), -1)
        self.assertEqual(c("1.9.0", "1.9.0b1"), 1)
        self.assertEqual(c("1.9.0rc1", "1.9.0rc2"), -1)
        self.assertEqual(c("3.5.0", "3.5.0.1"), -1)

    def test_ranges(self):
        v = REPO["jquery"]["vulnerabilities"]
        self.assertTrue(retire.in_range("1.6.2", v[0]))
        self.assertFalse(retire.in_range("1.6.3", v[0]))
        self.assertTrue(retire.in_range("1.8.3", v[1]))
        self.assertFalse(retire.in_range("1.3.9", v[1]))
        self.assertFalse(retire.in_range("1.12.0", v[1]))


class IdentifyTest(unittest.TestCase):
    def test_by_uri_filename_content_hash_and_replace(self):
        self.assertEqual(repo.identify("https://cdn.example.net/1.8.3/jquery.min.js"), [("jquery", "1.8.3")])
        self.assertEqual(repo.identify("https://cdn.example.net/js/jquery-2.1.4.min.js?v=9"), [("jquery", "2.1.4")])
        self.assertEqual(repo.identify("https://example.com/a.js", b"/*! jQuery v1.7.2 | (c) */"), [("jquery", "1.7.2")])
        self.assertEqual(repo.identify("https://example.com/a.js", b"known jquery build"), [("jquery", "1.6.1")])
        self.assertEqual(repo.identify("https://example.com/a.js", b'var a="3.1.0",b=1'), [("jquery", "3.1.0")])
        self.assertEqual(repo.identify("https://example.com/app.js", b"function app(){}"), [])

    def test_unreadable_patterns_are_skipped(self):
        self.assertEqual(repo.components["broken"]["extractors"]["filecontent"], [])

    def test_vulnerabilities_carry_only_valid_cve_ids(self):
        vulns = repo.vulnerabilities("jquery", "1.8.3")
        self.assertEqual(sorted(v["severity"] for v in vulns), ["high", "medium"])
        cves = sorted(c for v in vulns for c in v["cve"])
        self.assertEqual(cves, ["CVE-2015-9251", "CVE-2020-11022"])

    def test_analyze(self):
        det = repo.analyze("https://cdn.example.net/1.8.3/jquery.min.js", None)
        self.assertEqual((det[0]["component"], det[0]["version"], len(det[0]["vulnerabilities"])), ("jquery", "1.8.3", 2))
        self.assertEqual(repo.analyze("https://cdn.example.net/3.6.0/jquery.min.js", None)[0]["vulnerabilities"], [])


class ScanTest(unittest.TestCase):
    OPTS = {"https": True, "port": 443, "max_pages": 20, "max_depth": 2, "timeout": 5, "total_timeout": 30,
            "user_agent": "t", "no_sandbox": True, "allow_private": False, "blocklist_dir": "/nonexistent",
            "max_scripts": 60}

    def run_scan(self, scripts, repository=repo):
        def crawl_(target, opts, host_guard, psl, registrable, **kw):
            self.hook = kw.get("script_hook")
            return {"start_url": "https://example.com/", "pages": [], "info": {"truncated": []}, "scripts": scripts}
        old = mod.retire.Repository.load
        mod.retire.Repository.load = classmethod(lambda cls, path=None: repository)
        try:
            return execute("external-resources-scanner", lambda run: mod.scan(run, self.OPTS, crawl_=crawl_))
        finally:
            mod.retire.Repository.load = old

    def test_known_vulnerable_jquery_gives_a_finding_with_cve_ids(self):
        scripts = {"https://example.com/js/jquery-1.8.3.min.js": {"detections": repo.analyze(
            "https://example.com/js/jquery-1.8.3.min.js?ver=1.8.3", None)}}
        _c, findings, body = self.run_scan(scripts)
        self.assertEqual(body["outcome"], "succeeded")
        js = {f["checkId"]: f for f in findings if "JS-VULN" in f["checkId"]}
        self.assertEqual(sorted(js), ["SAMMA-EXTRES-JS-VULN-HIGH", "SAMMA-EXTRES-JS-VULN-MEDIUM"])
        self.assertEqual(js["SAMMA-EXTRES-JS-VULN-MEDIUM"]["severity"], "MEDIUM")
        self.assertEqual(js["SAMMA-EXTRES-JS-VULN-HIGH"]["cveIds"], ["CVE-2020-11022"])
        self.assertEqual(js["SAMMA-EXTRES-JS-VULN-MEDIUM"]["cveIds"], ["CVE-2015-9251"])
        self.assertIn("jquery 1.8.3", js["SAMMA-EXTRES-JS-VULN-HIGH"]["evidence"])
        self.assertEqual(js["SAMMA-EXTRES-JS-VULN-HIGH"]["endpoint"]["host"], "example.com")
        self.assertNotIn("ver=", json.dumps(findings))
        inventory = [f for f in findings if f["checkId"] == "SAMMA-EXTRES-INVENTORY"][0]
        self.assertEqual(inventory["raw"]["js_libraries"],
                         [{"script": "https://example.com/js/jquery-1.8.3.min.js", "component": "jquery",
                           "version": "1.8.3", "vulnerabilities": 2}])

    def test_two_libraries_on_one_origin_share_a_finding_per_severity(self):
        scripts = {
            "https://example.com/jquery-1.8.3.js": {"detections": repo.analyze("https://example.com/jquery-1.8.3.js", None)},
            "https://example.com/lodash-4.17.0.js": {"detections": repo.analyze("https://example.com/lodash-4.17.0.js", None)},
        }
        _c, findings, _b = self.run_scan(scripts)
        ids = [f["checkId"] for f in findings if "JS-VULN" in f["checkId"]]
        self.assertEqual(sorted(ids), ["SAMMA-EXTRES-JS-VULN-CRITICAL", "SAMMA-EXTRES-JS-VULN-HIGH", "SAMMA-EXTRES-JS-VULN-MEDIUM"])

    def test_patched_library_gives_no_finding(self):
        scripts = {"https://example.com/3.6.0/jquery.js": {"detections": repo.analyze("https://example.com/3.6.0/jquery.js", None)}}
        _c, findings, _b = self.run_scan(scripts)
        self.assertEqual([f["checkId"] for f in findings], ["SAMMA-EXTRES-INVENTORY"])

    def test_missing_repository_skips_the_pass_and_passes_no_hook(self):
        _c, findings, body = self.run_scan({}, repository=None)
        self.assertEqual(body["outcome"], "succeeded")
        self.assertIsNone(self.hook)

    def test_hook_is_passed_when_the_repository_is_there(self):
        self.run_scan({})
        self.assertEqual(self.hook.__func__, retire.Repository.analyze)

    def test_script_cap_zero_turns_the_pass_off(self):
        self.OPTS = dict(self.OPTS, max_scripts=0)
        self.run_scan({})
        self.assertIsNone(self.hook)

    def test_origin_cap_keeps_findings_under_the_report_cap(self):
        scripts = {"https://h%d.example.net/jquery-1.8.3.js" % i: {"detections": repo.analyze("https://x/jquery-1.8.3.js", None)}
                   for i in range(60)}
        _c, findings, _b = self.run_scan(scripts)
        self.assertLessEqual(len(findings), 200)
        inventory = [f for f in findings if f["checkId"] == "SAMMA-EXTRES-INVENTORY"][0]
        self.assertEqual(inventory["raw"]["origins_dropped_from_findings"]["SAMMA-EXTRES-JS-VULN-HIGH"], 60 - mod.MAX_PER_CHECK)


if __name__ == "__main__":
    unittest.main()
