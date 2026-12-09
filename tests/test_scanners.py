"""Each scanner's classification, driven through fakes: no network, no
third-party modules."""

import email.message
import io
import socket
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone

from samma_finding import netutil
from .helpers import execute, load_scanner, make_run

V6 = netutil.ResolvedAddress(socket.AF_INET6, "2001:db8::10", ("2001:db8::10", 0, 0, 0))
V4 = netutil.ResolvedAddress(socket.AF_INET, "192.0.2.10", ("192.0.2.10", 0))


def ids(findings):
    return [f["checkId"] for f in findings]


class PortScannerTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_scanner("port-scanner")

    def test_settings_precedence(self):
        self.assertEqual(self.mod.settings({"PORT": "22"}, cfg={})["ports"], [22])
        self.assertEqual(self.mod.settings({"PORTS": "80, 443,"}, cfg={})["ports"], [80, 443])
        self.assertEqual(self.mod.settings({}, cfg={"defaults": {"ports": [1, 2], "timeout": 7}}),
                         {"ports": [1, 2], "timeout": 7.0})
        self.assertEqual(self.mod.settings({}, cfg={})["ports"], [80, 443, 8080, 8443])

    def test_dual_stack_open_ports_become_one_finding_per_port(self):
        open_on = {(443, "ipv6"), (443, "ipv4"), (22, "ipv4")}

        def probe(address, port, timeout):
            return (port, address.family_name) in open_on

        opts = {"ports": [443, 22, 8080], "timeout": 1}
        code, findings, body = execute(
            "port-scanner",
            lambda run: self.mod.scan(run, opts, resolve=lambda host: [V6, V4], probe=probe),
            target="dual.example")
        self.assertEqual(code, 0)
        self.assertEqual(ids(findings), ["SAMMA-PORT-OPEN", "SAMMA-PORT-OPEN-ADMIN"])
        https, ssh = findings
        self.assertEqual(https["endpoint"], {"host": "dual.example", "port": 443, "scheme": "https"})
        self.assertEqual([a["status"] for a in https["raw"]["addresses"]], ["open", "open"])
        self.assertEqual(ssh["severity"], "HIGH")
        self.assertEqual(ssh["endpoint"]["scheme"], "ssh")
        self.assertIn("192.0.2.10 (ipv4)", ssh["evidence"])
        self.assertNotIn("2001:db8::10", ssh["evidence"], "closed addresses are not evidence")
        self.assertEqual([a["status"] for a in ssh["raw"]["addresses"]], ["closed", "open"])
        self.assertEqual((ssh["host"], ssh["port"], ssh["status"], ssh["type"]),
                         ("dual.example", 22, "open", "PortScan"))
        self.assertEqual(body["findingCount"], 2)

    def test_ipv6_literal_target(self):
        literal = netutil.resolve("2001:db8::1", None)
        seen = []

        def probe(address, port, timeout):
            seen.append((address.family, port))
            return True

        _code, findings, _body = execute(
            "port-scanner",
            lambda run: self.mod.scan(run, {"ports": [80], "timeout": 1},
                                      resolve=lambda host: literal, probe=probe),
            target="2001:db8::1")
        self.assertEqual(seen, [(socket.AF_INET6, 80)])
        self.assertEqual(findings[0]["endpoint"]["host"], "2001:db8::1")
        self.assertEqual(findings[0]["raw"]["addresses"][0]["family"], "ipv6")

    def test_unresolvable_target_is_a_failed_run(self):
        def resolve(host):
            raise socket.gaierror(-2, "Name or service not known")

        code, findings, body = execute(
            "port-scanner",
            lambda run: self.mod.scan(run, {"ports": [80], "timeout": 1}, resolve=resolve))
        self.assertEqual((code, findings, body["outcome"]), (1, [], "failed"))
        self.assertTrue(body["message"].startswith("gaierror"), body["message"])


class TlsScannerTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_scanner("tls-scanner")
        self.now = datetime(2026, 10, 24, 12, 0, 0, tzinfo=timezone.utc)

    def cert(self, days):
        not_after = self.now + timedelta(days=days)
        return self.mod.parse_certificate({
            "notAfter": not_after.strftime("%b %d %H:%M:%S %Y GMT"),
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Let's Encrypt"),),),
        }, now=self.now)

    def obs(self, **kwargs):
        base = {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                "cert": self.cert(60), "verify_error": None, "protocol_error": None}
        base.update(kwargs)
        return base

    def test_parse_certificate(self):
        cert = self.cert(42)
        self.assertEqual((cert["days_remaining"], cert["expired"], cert["subject_cn"], cert["issuer"]),
                         (42, False, "example.com", "Let's Encrypt"))

    def test_healthy_endpoint_is_inventory_only(self):
        findings = self.mod.classify(self.obs())
        self.assertEqual([f[0] for f in findings], ["SAMMA-TLS-CERTIFICATE"])
        self.assertIn("issuer=Let's Encrypt", findings[0][1])

    def test_deprecated_protocol_and_weak_cipher(self):
        found = dict(self.mod.classify(self.obs(protocol="TLSv1", cipher="DES-CBC3-SHA")))
        self.assertIn("SAMMA-TLS-PROTOCOL-DEPRECATED", found)
        self.assertIn("SAMMA-TLS-CIPHER-WEAK", found)
        self.assertEqual(found["SAMMA-TLS-PROTOCOL-DEPRECATED"], "negotiated TLSv1")
        for strong in ("ECDHE-RSA-AES128-GCM-SHA256", "TLS_CHACHA20_POLY1305_SHA256"):
            self.assertFalse(self.mod.is_weak_cipher(strong), strong)
        for weak in ("RC4-SHA", "NULL-MD5", "EXP-RC2-CBC-MD5", "ADH-AES128-SHA"):
            self.assertTrue(self.mod.is_weak_cipher(weak), weak)

    def test_server_too_old_to_negotiate(self):
        found = dict(self.mod.classify(self.obs(protocol=None, cipher=None, cert=None,
                                                protocol_error="UNSUPPORTED_PROTOCOL")))
        self.assertEqual(list(found), ["SAMMA-TLS-PROTOCOL-DEPRECATED"])

    def test_expiry(self):
        self.assertIn("SAMMA-TLS-CERT-EXPIRING", dict(self.mod.classify(self.obs(cert=self.cert(10)))))
        self.assertNotIn("SAMMA-TLS-CERT-EXPIRING", dict(self.mod.classify(self.obs(cert=self.cert(15)))))
        expired = dict(self.mod.classify(self.obs(cert=self.cert(-3))))
        self.assertIn("SAMMA-TLS-CERT-EXPIRED", expired)
        self.assertIn("3 days ago", expired["SAMMA-TLS-CERT-EXPIRED"])

    def test_verification_errors(self):
        invalid = dict(self.mod.classify(self.obs(protocol=None, cipher=None, cert=None,
                                                  verify_error="self-signed certificate")))
        self.assertEqual(list(invalid), ["SAMMA-TLS-CERT-INVALID"])
        expired = dict(self.mod.classify(self.obs(protocol=None, cipher=None, cert=None,
                                                  verify_error="certificate has expired")))
        self.assertEqual(list(expired), ["SAMMA-TLS-CERT-EXPIRED"])

    def test_connection_refused_is_a_failed_run(self):
        def connect(host, port, timeout):
            raise ConnectionRefusedError(111, "Connection refused")

        opts = {"port": 443, "timeout": 1, "verify_cert": True}
        code, findings, body = execute("tls-scanner", lambda run: self.mod.scan(run, opts, connect=connect))
        self.assertEqual((code, findings, body["outcome"]), (1, [], "failed"))
        self.assertIn("ConnectionRefusedError", body["message"])

    def test_settings(self):
        opts = self.mod.settings({"VERIFY_CERT": "false", "PORT": "8443"}, cfg={})
        self.assertEqual((opts["port"], opts["verify_cert"], opts["timeout"]), (8443, False, 5.0))

    # -- cipher survey and modern checks ------------------------------------

    def survey(self, **supported):
        base = {"TLSv1": [], "TLSv1.1": [], "TLSv1.2": ["ECDHE-RSA-AES128-GCM-SHA256"],
                "TLSv1.3": ["TLS_AES_256_GCM_SHA384"]}
        base.update(supported)
        return base

    def test_clean_survey_only_adds_the_inventory(self):
        ids = [f[0] for f in self.mod.classify(self.obs(supported=self.survey(),
                                                        key={"type": "RSA", "bits": 2048}))]
        self.assertEqual(ids, ["SAMMA-TLS-CERTIFICATE", "SAMMA-TLS-SUPPORTED"])

    def test_old_protocols_accepted_beyond_the_negotiated_one(self):
        found = dict(self.mod.classify(self.obs(supported=self.survey(
            **{"TLSv1": ["AES128-SHA"], "TLSv1.1": ["AES128-SHA"]}))))
        self.assertEqual(found["SAMMA-TLS-PROTOCOL-DEPRECATED"], "server accepts TLSv1, TLSv1.1")

    def test_weak_ciphers_from_any_version(self):
        found = dict(self.mod.classify(self.obs(supported=self.survey(
            **{"TLSv1.2": ["ECDHE-RSA-AES128-GCM-SHA256", "DES-CBC3-SHA", "RC4-SHA"]}))))
        self.assertEqual(found["SAMMA-TLS-CIPHER-WEAK"],
                         "server accepts weak cipher suites: DES-CBC3-SHA, RC4-SHA")

    def test_no_forward_secrecy(self):
        self.assertTrue(self.mod.has_forward_secrecy("ECDHE-RSA-AES128-GCM-SHA256"))
        self.assertTrue(self.mod.has_forward_secrecy("DHE-RSA-AES256-SHA"))
        self.assertTrue(self.mod.has_forward_secrecy("TLS_CHACHA20_POLY1305_SHA256"))
        self.assertFalse(self.mod.has_forward_secrecy("AES256-GCM-SHA384"))
        found = dict(self.mod.classify(self.obs(supported=self.survey(
            **{"TLSv1.2": ["ECDHE-RSA-AES128-GCM-SHA256", "AES128-GCM-SHA256"]}))))
        self.assertEqual(found["SAMMA-TLS-NO-PFS"], "accepted without forward secrecy: AES128-GCM-SHA256")

    def test_no_tls13(self):
        found = dict(self.mod.classify(self.obs(protocol="TLSv1.2", cipher="ECDHE-RSA-AES128-GCM-SHA256",
                                                supported=self.survey(**{"TLSv1.3": []}))))
        self.assertIn("SAMMA-TLS-NO-TLS13", found)

    def test_tls13_untested_is_not_a_finding(self):
        supported = self.survey()
        del supported["TLSv1.3"]  # this client could not test it
        self.assertNotIn("SAMMA-TLS-NO-TLS13", dict(self.mod.classify(self.obs(supported=supported))))

    def test_weak_key(self):
        weak = dict(self.mod.classify(self.obs(key={"type": "RSA", "bits": 1024})))
        self.assertEqual(weak["SAMMA-TLS-KEY-WEAK"], "RSA key of 1024 bits (minimum 2048)")
        self.assertIn("SAMMA-TLS-KEY-WEAK", dict(self.mod.classify(self.obs(key={"type": "EC", "bits": 192}))))
        for key in ({"type": "RSA", "bits": 2048}, {"type": "EC", "bits": 256},
                    {"type": "Ed25519", "bits": 256}):
            self.assertNotIn("SAMMA-TLS-KEY-WEAK", dict(self.mod.classify(self.obs(key=key))))

    def test_san_mismatch_replaces_the_generic_invalid_finding(self):
        found = dict(self.mod.classify(self.obs(
            hostname_mismatch="certificate names a.example.org, not example.com")))
        self.assertEqual(found["SAMMA-TLS-SAN-MISMATCH"], "certificate names a.example.org, not example.com")
        via_error = dict(self.mod.classify(self.obs(
            protocol=None, cipher=None, cert=None,
            verify_error="Hostname mismatch, certificate is not valid for 'example.com'.")))
        self.assertEqual(list(via_error), ["SAMMA-TLS-SAN-MISMATCH"])

    def test_hostname_matching(self):
        from samma_finding import certparse
        parsed = {"dns_names": ["example.com", "*.example.org"], "ip_names": ["192.0.2.5"]}
        for host, ok in (("example.com", True), ("EXAMPLE.com.", True), ("www.example.com", False),
                         ("a.example.org", True), ("a.b.example.org", False), ("example.org", False),
                         ("192.0.2.5", True), ("192.0.2.6", False)):
            self.assertEqual(certparse.matches_host(host, parsed), ok, host)
        only_cn = {"dns_names": [], "ip_names": []}
        self.assertTrue(certparse.matches_host("example.com", only_cn, "Example.com"))
        self.assertFalse(certparse.matches_host("example.com", {"dns_names": ["other.test"], "ip_names": []},
                                                "example.com"))

    def test_der_reader_on_a_generated_certificate(self):
        import shutil
        import subprocess
        import tempfile
        from samma_finding import certparse
        if not shutil.which("openssl"):
            self.skipTest("openssl not installed")
        with tempfile.TemporaryDirectory() as tmp:
            for alg, extra, expect in (("rsa:1024", [], ("RSA", 1024)),
                                       ("ec", ["-pkeyopt", "ec_paramgen_curve:prime256v1"], ("EC", 256))):
                key, crt = tmp + "/k.pem", tmp + "/c.pem"
                keyargs = ["-newkey", alg] + (["-pkeyopt"] + [extra[1]] if extra else [])
                subprocess.run(["openssl", "req", "-x509", "-nodes", "-keyout", key, "-out", crt,
                                "-days", "2", "-subj", "/CN=host.example.com",
                                "-addext", "subjectAltName=DNS:host.example.com,DNS:*.example.org,IP:192.0.2.5"]
                               + keyargs, check=True, capture_output=True)
                der = subprocess.run(["openssl", "x509", "-in", crt, "-outform", "DER"],
                                     check=True, capture_output=True).stdout
                parsed = certparse.parse(der)
                self.assertEqual((parsed["key_type"], parsed["key_bits"]), expect)
                self.assertEqual(parsed["dns_names"], ["host.example.com", "*.example.org"])
                self.assertEqual(parsed["ip_names"], ["192.0.2.5"])
        self.assertIsNone(certparse.parse(b"\x30\x03garbage"))
        self.assertIsNone(certparse.parse(b""))

    def test_cipher_enumeration_removes_each_accepted_suite(self):
        server = {"TLSv1.2": ["A-ONE", "B-TWO", "C-THREE"], "TLSv1": ["A-ONE"]}
        offers = []

        def fake_probe(target, opts, version, ciphers, connect):
            name = {ssl_v: n for n, ssl_v in self.mod.PROBE_VERSIONS}[version]
            offers.append((name, ciphers))
            if name == "TLSv1.1":
                raise self.mod.ProbeUnavailable("not testable here")
            remaining = [c for c in server.get(name, []) if "!" + c not in ciphers]
            if name == "TLSv1.3":
                return None
            return remaining[0] if remaining else None

        supported, truncated = self.mod.enumerate_ciphers("example.com", {"max_probes": 50}, fake_probe)
        self.assertEqual(supported, {"TLSv1.3": [], "TLSv1.2": ["A-ONE", "B-TWO", "C-THREE"],
                                     "TLSv1": ["A-ONE"]})
        self.assertFalse(truncated)
        self.assertNotIn("TLSv1.1", supported)
        self.assertTrue(offers[-1][1].endswith(":!A-ONE"))

    def test_probe_budget_is_respected_and_tls13_goes_first(self):
        calls = []

        def endless(target, opts, version, ciphers, connect):
            calls.append(version)
            return "C%d" % len(calls)

        supported, truncated = self.mod.enumerate_ciphers("example.com", {"max_probes": 4}, endless)
        self.assertEqual(len(calls), 4)
        self.assertTrue(truncated)
        self.assertIn("TLSv1.3", supported)

    def test_scan_end_to_end_with_canned_survey(self):
        class Used(object):
            def describe(self):
                return {"address": "192.0.2.1", "family": "ipv4"}

        def fake_probe(target, opts, version, ciphers, connect):
            if version.name == "TLSv1_2" and "!AES128-SHA" not in ciphers:
                return "AES128-SHA"
            return None

        def fake_handshake(target, opts, connect):
            return (self.obs(protocol="TLSv1.2", cipher="AES128-SHA", key={"type": "RSA", "bits": 1024},
                             hostname_mismatch="certificate names other.test, not example.com"),
                    {"host": target, "type": "TLSScan"})

        original = self.mod.handshake
        self.mod.handshake = fake_handshake
        try:
            opts = {"port": 443, "timeout": 1, "verify_cert": True, "enumerate": True, "max_probes": 20}
            code, findings, body = execute("tls-scanner", lambda run: self.mod.scan(
                run, opts, connect=None, probe_=fake_probe))
        finally:
            self.mod.handshake = original
        ids = {f["checkId"] for f in findings}
        self.assertEqual(code, 0)
        self.assertTrue({"SAMMA-TLS-NO-TLS13", "SAMMA-TLS-NO-PFS", "SAMMA-TLS-KEY-WEAK",
                         "SAMMA-TLS-SAN-MISMATCH", "SAMMA-TLS-SUPPORTED"} <= ids, ids)
        self.assertNotIn("password", str(findings).lower())

    def test_survey_can_be_switched_off(self):
        opts = self.mod.settings({"ENUMERATE": "false", "MAX_PROBES": "7"}, cfg={})
        self.assertEqual((opts["enumerate"], opts["max_probes"]), (False, 7))
        self.assertEqual(self.mod.settings({}, cfg={})["enumerate"], True)


class HttpHeadersScannerTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_scanner("http-headers-scanner")

    def test_nothing_set_over_https(self):
        found = [f[0] for f in self.mod.classify({}, https=True, status_code=200)]
        self.assertEqual(found, [
            "SAMMA-HEADERS-HSTS-MISSING", "SAMMA-HEADERS-CSP-MISSING",
            "SAMMA-HEADERS-X-CONTENT-TYPE-OPTIONS-MISSING", "SAMMA-HEADERS-X-FRAME-OPTIONS-MISSING",
            "SAMMA-HEADERS-REFERRER-POLICY-MISSING", "SAMMA-HEADERS-PERMISSIONS-POLICY-MISSING",
            "SAMMA-HEADERS-OBSERVED"])

    def test_hsts_is_not_judged_over_plain_http(self):
        found = [f[0] for f in self.mod.classify({}, https=False)]
        self.assertNotIn("SAMMA-HEADERS-HSTS-MISSING", found)

    def test_csp_frame_ancestors_supersedes_x_frame_options(self):
        headers = {"content-security-policy": "default-src 'self'; frame-ancestors 'none'"}
        found = [f[0] for f in self.mod.classify(headers, https=False)]
        self.assertNotIn("SAMMA-HEADERS-X-FRAME-OPTIONS-MISSING", found)
        self.assertNotIn("SAMMA-HEADERS-CSP-MISSING", found)

    def test_deprecated_xss_filter_enabled(self):
        found = dict((f[0], f[1]) for f in self.mod.classify({"x-xss-protection": "1; mode=block"}, https=False))
        self.assertIn("SAMMA-HEADERS-X-XSS-PROTECTION-ENABLED", found)
        found = [f[0] for f in self.mod.classify({"x-xss-protection": "0"}, https=False)]
        self.assertNotIn("SAMMA-HEADERS-X-XSS-PROTECTION-ENABLED", found)

    def test_all_set_is_inventory_only(self):
        headers = {h: "x" for h in self.mod.SECURITY_HEADERS}
        headers["x-xss-protection"] = "0"
        headers["strict-transport-security"] = "max-age=31536000; includeSubDomains"
        findings = self.mod.classify(headers, https=True, status_code=200)
        self.assertEqual([f[0] for f in findings], ["SAMMA-HEADERS-OBSERVED"])
        self.assertIn("missing: none", findings[0][1])

    def test_scan_shapes(self):
        headers = {"strict-transport-security": "max-age=31536000", "x-frame-options": "DENY"}
        opts = {"https": True, "port": 443, "timeout": 1}
        code, findings, _body = execute(
            "http-headers-scanner",
            lambda run: self.mod.scan(run, opts, fetch_=lambda target, o: (200, headers, None),
                                      head_=lambda *a: (404, {}, None)))
        self.assertEqual(code, 0)
        by_id = {f["checkId"]: f for f in findings}
        csp = by_id["SAMMA-HEADERS-CSP-MISSING"]
        self.assertEqual(csp["endpoint"], {"host": "example.com", "port": 443, "scheme": "https"})
        self.assertEqual(csp["raw"]["header"], "content-security-policy")
        self.assertFalse(csp["raw"]["present"])
        self.assertEqual(csp["raw"]["status_code"], 200)
        observed = by_id["SAMMA-HEADERS-OBSERVED"]
        self.assertEqual(observed["raw"]["headers"]["x-frame-options"], "DENY")
        self.assertIn("present: strict-transport-security=max-age=31536000", observed["evidence"])

    def ids(self, headers, https=True):
        return [f[0] for f in self.mod.classify_values(headers, https)]

    def test_weak_csp(self):
        for csp in ("script-src 'self' 'unsafe-inline'", "default-src * ", "default-src 'self' data:",
                    "script-src 'unsafe-eval' https://a.example"):
            self.assertEqual(self.ids({"content-security-policy": csp}), ["SAMMA-HEADERS-CSP-WEAK"], csp)

    def test_strong_csp_is_not_flagged(self):
        for csp in ("default-src 'self'; img-src * data:", "script-src 'self' *.example.com",
                    "script-src 'nonce-abc' 'unsafe-inline'", "script-src 'unsafe-inline' 'strict-dynamic'",
                    "script-src 'self'; style-src 'unsafe-inline'"):
            self.assertEqual(self.ids({"content-security-policy": csp}), [], csp)

    def test_script_src_overrides_default_src(self):
        csp = "default-src *; script-src 'self'"
        self.assertEqual(self.ids({"content-security-policy": csp}), [])

    def test_hsts_values(self):
        short = self.ids({"strict-transport-security": "max-age=300; includeSubDomains"})
        self.assertEqual(short, ["SAMMA-HEADERS-HSTS-MAX-AGE-SHORT"])
        self.assertEqual(self.ids({"strict-transport-security": "max-age=15552000"}),
                         ["SAMMA-HEADERS-HSTS-INCLUDE-SUBDOMAINS-MISSING"])
        self.assertEqual(self.ids({"strict-transport-security": "max-age=31536000; includeSubDomains; preload"}), [])
        self.assertEqual(self.ids({"strict-transport-security": "garbage; includeSubDomains"}),
                         ["SAMMA-HEADERS-HSTS-MAX-AGE-SHORT"])
        self.assertEqual(self.ids({"strict-transport-security": "max-age=1"}, https=False), [])

    def test_hsts_parsing(self):
        self.assertEqual(self.mod.classify_hsts('Max-Age="600"; includesubdomains'), (600, True))
        self.assertEqual(self.mod.classify_hsts("preload"), (None, False))

    def test_referrer_policy(self):
        for value, flagged in (("unsafe-url", True), ("no-referrer-when-downgrade", True),
                               ("no-referrer, unsafe-url", True), ("unsafe-url, same-origin", False),
                               ("strict-origin-when-cross-origin", False), ("no-referrer", False)):
            expected = ["SAMMA-HEADERS-REFERRER-POLICY-PERMISSIVE"] if flagged else []
            self.assertEqual(self.ids({"referrer-policy": value}), expected, value)

    def test_version_disclosure(self):
        self.assertEqual(self.ids({"server": "nginx/1.18.0 (Ubuntu)"}), ["SAMMA-HEADERS-SERVER-VERSION-DISCLOSED"])
        self.assertEqual(self.ids({"server": "Microsoft-IIS/10.0"}), ["SAMMA-HEADERS-SERVER-VERSION-DISCLOSED"])
        self.assertEqual(self.ids({"x-powered-by": "PHP/7.4.3"}), ["SAMMA-HEADERS-X-POWERED-BY-DISCLOSED"])
        self.assertEqual(self.ids({"x-powered-by": "PHP 8.1"}), ["SAMMA-HEADERS-X-POWERED-BY-DISCLOSED"])
        for value in ("nginx", "Express", "cloudflare", "ASP.NET"):
            self.assertEqual(self.ids({"server": value, "x-powered-by": value}), [], value)

    def test_summary_can_be_left_out(self):
        findings = self.mod.classify({}, https=False, status_code=200, summary=False)
        self.assertNotIn("SAMMA-HEADERS-OBSERVED", [f[0] for f in findings])

    def test_next_hop(self):
        hop = self.mod.next_hop
        self.assertEqual(hop("a.test", False, 80, "/login", "https://a.test/signin?x=1"), (True, 443, "/signin?x=1"))
        self.assertEqual(hop("a.test", True, 443, "/login", "/sso"), (True, 443, "/sso"))
        self.assertEqual(hop("a.test", True, 443, "/a/b", "c"), (True, 443, "/a/c"))
        self.assertEqual(hop("a.test", True, 8443, "/", "//A.test:9000/x"), (True, 8443, "/x"))
        self.assertIsNone(hop("a.test", True, 443, "/", "https://other.test/"))
        self.assertIsNone(hop("a.test", True, 443, "/", "ftp://a.test/"))

    def test_probe_follows_redirects_and_stops(self):
        calls = []

        def head(target, https, port, path, timeout):
            calls.append((https, port, path))
            if path == "/login":
                return 302, {}, "https://example.com/sso"
            return 200, {"server": "x"}, None
        opts = {"https": False, "port": 80, "timeout": 1}
        final, used = self.mod.probe("example.com", opts, "/login", 5, head=head)
        self.assertEqual((final[2:], used), ((True, 443, "/sso"), 2))
        self.assertEqual(calls, [(False, 80, "/login"), (True, 443, "/sso")])

        loop = lambda *a: (302, {}, "/login")
        final, used = self.mod.probe("example.com", opts, "/login", 50, head=loop)
        self.assertEqual((final, used), (None, self.mod.MAX_REDIRECTS + 1))
        away = lambda *a: (302, {}, "https://elsewhere.test/")
        self.assertEqual(self.mod.probe("example.com", opts, "/login", 5, head=away), (None, 1))
        self.assertEqual(self.mod.probe("example.com", opts, "/login", 0, head=head), (None, 0))

    def test_scan_checks_extra_paths_and_caps_requests(self):
        count = []

        def head(target, https, port, path, timeout):
            count.append(path)
            if path == "/login":
                return 200, {"server": "nginx/1.2.3", "x-content-type-options": "nosniff"}, None
            if path == "/api":
                return 404, {}, None
            return 302, {}, "/api"
        opts = {"https": True, "port": 443, "timeout": 1}
        code, findings, _b = execute(
            "http-headers-scanner",
            lambda run: self.mod.scan(run, opts, fetch_=lambda t, o: (200, {}, None), head_=head))
        self.assertEqual(code, 0)
        login = [f for f in findings if f["raw"].get("path") == "/login"]
        self.assertIn("SAMMA-HEADERS-SERVER-VERSION-DISCLOSED", [f["checkId"] for f in login])
        self.assertNotIn("SAMMA-HEADERS-OBSERVED", [f["checkId"] for f in login])
        self.assertTrue(all(f["evidence"].startswith("/login ") for f in login))
        self.assertEqual(login[0]["endpoint"], {"host": "example.com", "port": 443, "scheme": "https"})
        self.assertFalse([f for f in findings if f["raw"].get("path") == "/api"])  # 404 is not judged
        self.assertLessEqual(len(count) + 1, self.mod.MAX_REQUESTS)

    def test_extra_path_ending_on_the_root_is_not_checked_twice(self):
        head = lambda target, https, port, path, timeout: (301, {}, "/") if path != "/" else (200, {}, None)
        opts = {"https": True, "port": 443, "timeout": 1}
        _c, findings, _b = execute(
            "http-headers-scanner",
            lambda run: self.mod.scan(run, opts, fetch_=lambda t, o: (200, {}, None), head_=head))
        self.assertEqual({f["raw"]["path"] for f in findings}, {"/"})

    def test_redirect_to_another_port_reports_that_endpoint(self):
        head = lambda target, https, port, path, timeout: (
            (302, {}, "https://example.com:8443/x") if port != 8443 else (200, {}, None))
        opts = {"https": False, "port": 80, "timeout": 1}
        _c, findings, _b = execute(
            "http-headers-scanner",
            lambda run: self.mod.scan(run, opts, fetch_=lambda t, o: (200, {}, None), head_=head))
        extra = [f for f in findings if f["raw"]["path"] == "/x"]
        self.assertTrue(extra)
        self.assertEqual(extra[0]["endpoint"]["port"], 8443)
        self.assertEqual(extra[0]["endpoint"]["scheme"], "https")

    def test_connection_error_is_a_failed_run(self):
        def fetch_(target, opts):
            raise socket.timeout("timed out")
        opts = {"https": False, "port": 80, "timeout": 1}
        code, _f, body = execute("http-headers-scanner", lambda run: self.mod.scan(run, opts, fetch_=fetch_))
        self.assertEqual((code, body["outcome"]), (1, "failed"))


class FakeOpener(object):
    """``responses`` maps a URL to an int status or to ``(redirect_code, location)``;
    an exception instance is raised."""

    def __init__(self, responses):
        self.responses = responses

    def open(self, url, timeout=None):
        answer = self.responses[url]
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, tuple):
            code, location = answer
            headers = email.message.Message()
            headers["Location"] = location
            raise urllib.error.HTTPError(url, code, "Moved", headers, io.BytesIO())
        if answer >= 400:
            raise urllib.error.HTTPError(url, answer, "Error", email.message.Message(), io.BytesIO())

        class Resp(object):
            status = answer
        return Resp()


class HttpRedirectScannerTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_scanner("http-redirect-scanner")
        self.opts = {"timeout": 1, "max_redirects": 4}

    def run_chain(self, target, responses):
        return execute("http-redirect-scanner",
                       lambda run: self.mod.scan(run, self.opts, opener=FakeOpener(responses)),
                       target=target)

    def test_to_url(self):
        self.assertEqual(self.mod.to_url("example.com"), "http://example.com")
        self.assertEqual(self.mod.to_url("https://example.com/x"), "https://example.com/x")
        self.assertEqual(self.mod.to_url("2001:db8::1"), "http://[2001:db8::1]")

    def test_http_to_https_is_inventory_only(self):
        code, findings, _b = self.run_chain("example.com", {
            "http://example.com": (301, "https://example.com/"),
            "https://example.com/": 200})
        self.assertEqual(code, 0)
        self.assertEqual(ids(findings), ["SAMMA-REDIRECT-CHAIN"])
        self.assertEqual(findings[0]["endpoint"], {"host": "example.com", "port": 80, "scheme": "http"})
        self.assertEqual(findings[0]["raw"]["hops"][0]["redirect_to"], "https://example.com/")

    def test_plain_http_final_is_https_missing(self):
        _c, findings, _b = self.run_chain("example.com", {"http://example.com": 200})
        self.assertEqual(ids(findings), ["SAMMA-REDIRECT-HTTPS-MISSING", "SAMMA-REDIRECT-CHAIN"])
        self.assertEqual(findings[0]["severity"], "MEDIUM")

    def test_relative_location_is_resolved(self):
        _c, findings, _b = self.run_chain("example.com", {
            "http://example.com": (302, "/login"),
            "http://example.com/login": 200})
        self.assertEqual(findings[-1]["raw"]["hops"][1]["url"], "http://example.com/login")

    def test_downgrade_and_offsite(self):
        _c, findings, _b = self.run_chain("https://shop.example", {
            "https://shop.example": (302, "http://cdn.other.net/"),
            "http://cdn.other.net/": 200})
        self.assertEqual(ids(findings), ["SAMMA-REDIRECT-DOWNGRADE", "SAMMA-REDIRECT-OFFSITE",
                                         "SAMMA-REDIRECT-CHAIN"])
        self.assertEqual(findings[0]["endpoint"], {"host": "shop.example", "port": 443, "scheme": "https"})

    def test_www_is_the_same_site(self):
        _c, findings, _b = self.run_chain("example.com", {
            "http://example.com": (301, "https://www.example.com/"),
            "https://www.example.com/": 200})
        self.assertNotIn("SAMMA-REDIRECT-OFFSITE", ids(findings))

    def test_non_http_location_is_not_followed(self):
        """detect#10: a redirect to file:// must never reach the opener."""
        opener = FakeOpener({"http://example.com": (302, "file:///etc/passwd")})
        _c, findings, _b = execute("http-redirect-scanner",
                                   lambda run: self.mod.scan(run, self.opts, opener=opener),
                                   target="example.com")
        hops = findings[-1]["raw"]["hops"]
        self.assertEqual(len(hops), 1)
        self.assertEqual(hops[0]["error"], "blocked redirect scheme: file")
        self.assertEqual(findings[-1]["raw"]["stop"], "blocked")

    def test_loop_is_too_many(self):
        _c, findings, _b = self.run_chain("a.example", {
            "http://a.example": (302, "http://a.example/b"),
            "http://a.example/b": (302, "http://a.example")})
        self.assertIn("SAMMA-REDIRECT-TOO-MANY", ids(findings))
        self.assertNotIn("SAMMA-REDIRECT-HTTPS-MISSING", ids(findings), "no final response to judge")

    def test_broken_hop_is_a_finding_but_a_dead_start_is_a_failed_run(self):
        _c, findings, _b = self.run_chain("a.example", {
            "http://a.example": (301, "https://gone.example/"),
            "https://gone.example/": urllib.error.URLError("Name or service not known")})
        self.assertIn("SAMMA-REDIRECT-BROKEN", ids(findings))
        code, findings, body = self.run_chain("a.example", {
            "http://a.example": urllib.error.URLError("connection refused")})
        self.assertEqual((code, findings, body["outcome"]), (1, [], "failed"))
        self.assertTrue(body["message"].startswith("URLError"))


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_el(tag, body):
    return bytes([tag]) + _der_len(len(body)) + body


def _dkim_record(bits):
    """A DKIM TXT value with a syntactically valid RSA public key of ``bits`` bits."""
    import base64
    modulus = (1 << (bits - 1)) | 1
    n = _der_el(0x02, b"\x00" + modulus.to_bytes(bits // 8, "big"))
    e = _der_el(0x02, b"\x01\x00\x01")
    rsa = _der_el(0x30, n + e)
    alg = _der_el(0x30, _der_el(0x06, bytes.fromhex("2a864886f70d010101")) + _der_el(0x05, b""))
    spki = _der_el(0x30, alg + _der_el(0x03, b"\x00" + rsa))
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(spki).decode()


class DnsScannerTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_scanner("dns-scanner")
        self.opts = {"record_types": ["A", "AAAA", "MX", "TXT"]}

    def fake(self, zone):
        """A resolver over ``{(name, type): [values]}``; a missing key is NXDOMAIN
        when the name has no records at all, else no answer."""
        names = {name for name, _t in zone}

        def query(name, rtype):
            if (name, rtype) in zone:
                return zone[(name, rtype)]
            if name in names:
                return None
            raise self.mod.NameDoesNotExist(name)
        return query

    def scan_zone(self, zone, target="example.com"):
        _c, findings, body = execute(
            "dns-scanner", lambda run: self.mod.scan(run, self.opts, query=self.fake(zone)), target=target)
        self.assertEqual(body["outcome"], "succeeded")
        return findings

    def test_records_become_one_inventory_finding(self):
        zone = {("example.com", "A"): ["192.0.2.1"], ("example.com", "AAAA"): None,
                ("example.com", "MX"): None, ("example.com", "TXT"): ['"hello"']}
        findings = self.scan_zone(zone)
        self.assertEqual(ids(findings)[0], "SAMMA-DNS-RECORDS")
        self.assertEqual(findings[0]["endpoint"], {"host": "example.com", "port": None, "scheme": "dns"})
        self.assertIn("AAAA: none", findings[0]["evidence"])
        self.assertIn("A: 192.0.2.1", findings[0]["evidence"])
        self.assertEqual(len(findings[0]["raw"]["records"]), 4)

    def test_web_only_domain_gets_no_mail_findings(self):
        zone = {("example.com", "A"): ["192.0.2.1"], ("example.com", "AAAA"): None,
                ("example.com", "MX"): None, ("example.com", "TXT"): None,
                ("example.com", "CAA"): ['0 issue "ca.example.net"'], ("example.com", "DNSKEY"): ["x"]}
        self.assertEqual(ids(self.scan_zone(zone)), ["SAMMA-DNS-RECORDS", "SAMMA-DNS-CAA-PRESENT"])

    def test_mail_domain_without_spf_or_dmarc(self):
        zone = {("example.com", "A"): None, ("example.com", "AAAA"): None,
                ("example.com", "MX"): ["10 mail.example.com."], ("example.com", "TXT"): ['"hello"'],
                ("example.com", "CAA"): None, ("example.com", "DNSKEY"): None, ("example.com", "DS"): None}
        self.assertEqual(ids(self.scan_zone(zone)), [
            "SAMMA-DNS-RECORDS", "SAMMA-DNS-SPF-MISSING", "SAMMA-DNS-DMARC-MISSING",
            "SAMMA-DNS-CAA-MISSING", "SAMMA-DNS-DNSSEC-NOT-SIGNED"])

    def test_spf_alone_enables_mail_checks_and_dkim(self):
        weak = _dkim_record(512)
        zone = {("example.com", "A"): None, ("example.com", "AAAA"): None, ("example.com", "MX"): None,
                ("example.com", "TXT"): ['"v=spf1 +all"'],
                ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=none"'],
                ("google._domainkey.example.com", "TXT"): ['"%s"' % weak],
                ("example.com", "CAA"): ['0 issue "ca.example.net"'], ("example.com", "DNSKEY"): ["k"]}
        findings = self.scan_zone(zone)
        self.assertEqual(ids(findings), [
            "SAMMA-DNS-RECORDS", "SAMMA-DNS-SPF-PERMISSIVE", "SAMMA-DNS-DMARC-POLICY-NONE",
            "SAMMA-DNS-DKIM-FOUND", "SAMMA-DNS-DKIM-WEAK-KEY", "SAMMA-DNS-CAA-PRESENT"])
        self.assertIn("512-bit", findings[4]["evidence"])

    def test_good_mail_setup_and_missing_dkim_selectors_are_quiet(self):
        zone = {("example.com", "A"): None, ("example.com", "AAAA"): None,
                ("example.com", "MX"): ["10 mail.example.com."], ("example.com", "TXT"): ['"v=spf1 mx -all"'],
                ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject"'],
                ("example.com", "CAA"): ['0 issue "ca.example.net"'], ("example.com", "DNSKEY"): ["k"]}
        self.assertEqual(ids(self.scan_zone(zone)), ["SAMMA-DNS-RECORDS", "SAMMA-DNS-CAA-PRESENT"])

    def test_query_errors_are_never_findings(self):
        def query(name, rtype):
            if name != "example.com" or rtype in ("A", "AAAA"):
                if rtype in ("A", "AAAA") and name == "example.com":
                    return ["192.0.2.1"]
                raise TimeoutError("timed out")
            if rtype == "MX":
                return ["10 mail.example.com."]
            if rtype in ("CAA", "DNSKEY", "DS", "CNAME"):
                raise TimeoutError("timed out")
            return None
        _c, findings, _b = execute("dns-scanner", lambda run: self.mod.scan(run, self.opts, query=query))
        self.assertEqual(ids(findings), ["SAMMA-DNS-RECORDS", "SAMMA-DNS-SPF-MISSING"])

    def test_dangling_cname_on_target_and_www(self):
        zone = {("example.com", "A"): None, ("example.com", "AAAA"): None, ("example.com", "MX"): None,
                ("example.com", "TXT"): None, ("example.com", "CAA"): ["0 issue \"x\""],
                ("example.com", "DNSKEY"): ["k"],
                ("www.example.com", "CNAME"): ["old.example.net."],
                ("example.com", "CNAME"): ["site.example.org."], ("site.example.org", "A"): ["192.0.2.9"]}
        findings = self.scan_zone(zone)
        self.assertEqual(ids(findings)[-2:], ["SAMMA-DNS-CNAME-RECORD", "SAMMA-DNS-CNAME-DANGLING"])
        self.assertIn("possible subdomain takeover", findings[-1]["evidence"])

    def test_takeover_prone_provider(self):
        zone = {("example.com", "A"): None, ("example.com", "AAAA"): None, ("example.com", "MX"): None,
                ("example.com", "TXT"): None, ("example.com", "CAA"): ["0 issue \"x\""],
                ("example.com", "DNSKEY"): ["k"],
                ("www.example.com", "CNAME"): ["gone.github.io."]}
        self.assertEqual(ids(self.scan_zone(zone))[-1], "SAMMA-DNS-CNAME-TAKEOVER-PRONE")

    def test_ip_target_skips_hygiene(self):
        asked = []

        def query(name, rtype):
            asked.append((name, rtype))
            return ["198.51.100.7"]
        _c, findings, _b = execute("dns-scanner", lambda run: self.mod.scan(run, self.opts, query=query),
                                   target="198.51.100.7")
        self.assertEqual(ids(findings), ["SAMMA-DNS-RECORDS"])
        self.assertEqual(len(asked), 4)

    def test_subdomain_target_skips_apex_only_checks(self):
        zone = {("app.example.com", "A"): ["192.0.2.1"], ("app.example.com", "AAAA"): None,
                ("app.example.com", "MX"): None, ("app.example.com", "TXT"): None,
                ("app.example.com", "CAA"): None}
        self.assertEqual(ids(self.scan_zone(zone, target="app.example.com")), ["SAMMA-DNS-RECORDS"])

    def test_query_budget_is_capped(self):
        probe = self.mod.Probe(lambda n, t: None, limit=3)
        states = [probe.ask("example.com", "TXT")[0] for _ in range(5)]
        self.assertEqual(states, ["absent"] * 3 + ["unknown"] * 2)

    def test_parse_spf(self):
        spf = self.mod.parse_spf(["v=spf1 include:a.example.net a mx -all"])
        self.assertEqual((spf["all"], spf["lookups"]), ("-", 3))
        self.assertEqual(self.mod.classify_spf(spf), [])
        self.assertEqual(self.mod.classify_spf(self.mod.parse_spf(["v=spf1 ?all"])), ["SAMMA-DNS-SPF-PERMISSIVE"])
        self.assertEqual(self.mod.classify_spf(self.mod.parse_spf(["v=spf1 all"])), ["SAMMA-DNS-SPF-PERMISSIVE"])
        self.assertEqual(self.mod.classify_spf(self.mod.parse_spf(["v=spf1 ~all"])), [])
        many = "v=spf1 " + " ".join("include:s%d.example.net" % i for i in range(11)) + " -all"
        self.assertEqual(self.mod.classify_spf(self.mod.parse_spf([many])), ["SAMMA-DNS-SPF-TOO-MANY-LOOKUPS"])
        self.assertIsNone(self.mod.parse_spf(["v=spf10 x", "hello"]))
        self.assertEqual(self.mod.classify_spf(None), ["SAMMA-DNS-SPF-MISSING"])

    def test_parse_dmarc(self):
        c = lambda *v: self.mod.classify_dmarc(self.mod.parse_dmarc(list(v)))
        self.assertEqual(c("v=DMARC1; p=reject; rua=mailto:r@example.com"), [])
        self.assertEqual(c("v=DMARC1; p=none"), ["SAMMA-DNS-DMARC-POLICY-NONE"])
        self.assertEqual(c("v=DMARC1; rua=mailto:r@example.com"), ["SAMMA-DNS-DMARC-INVALID"])
        self.assertEqual(c("v=DMARC1; p=bogus"), ["SAMMA-DNS-DMARC-INVALID"])
        self.assertEqual(c("v=DMARC1; p=reject", "v=DMARC1; p=none"), ["SAMMA-DNS-DMARC-INVALID"])
        self.assertEqual(self.mod.classify_dmarc(None), ["SAMMA-DNS-DMARC-MISSING"])

    def test_dkim_key_bits(self):
        self.assertEqual(self.mod.dkim_key_bits(_dkim_record(512)), 512)
        self.assertEqual(self.mod.dkim_key_bits(_dkim_record(1024)), 1024)
        self.assertEqual(self.mod.dkim_key_bits(_dkim_record(2048)), 2048)
        self.assertIsNone(self.mod.dkim_key_bits("v=DKIM1; k=rsa; p="))
        self.assertIsNone(self.mod.dkim_key_bits("v=DKIM1; k=ed25519; p=AAAA"))
        self.assertIsNone(self.mod.dkim_key_bits("v=DKIM1; p=!!notbase64"))
        self.assertIsNone(self.mod.dkim_key_bits("v=DKIM1; p=AAAA"))
        self.assertEqual(self.mod.classify_dkim(_dkim_record(1024)), ["SAMMA-DNS-DKIM-FOUND"])
        self.assertEqual(self.mod.classify_dkim(_dkim_record(768)),
                         ["SAMMA-DNS-DKIM-FOUND", "SAMMA-DNS-DKIM-WEAK-KEY"])

    def test_txt_value_joins_chunks(self):
        self.assertEqual(self.mod.txt_value('"v=spf1 " "-all"'), "v=spf1 -all")

    def test_nxdomain(self):
        def query(target, rtype):
            raise self.mod.NameDoesNotExist(target)
        _c, findings, body = execute("dns-scanner", lambda run: self.mod.scan(run, self.opts, query=query))
        self.assertEqual(ids(findings), ["SAMMA-DNS-NXDOMAIN"])
        self.assertEqual(body["outcome"], "succeeded")

    def test_partial_errors_are_evidence_but_total_failure_fails_the_run(self):
        def partial(target, rtype):
            if rtype == "TXT":
                raise TimeoutError("timed out")
            return ["x"]
        _c, findings, body = execute("dns-scanner", lambda run: self.mod.scan(run, self.opts, query=partial))
        self.assertEqual(body["outcome"], "succeeded")
        self.assertIn("TXT: error TimeoutError", findings[0]["evidence"])

        def total(target, rtype):
            raise TimeoutError("timed out")
        code, findings, body = execute("dns-scanner", lambda run: self.mod.scan(run, self.opts, query=total))
        self.assertEqual((code, findings, body["outcome"]), (1, [], "failed"))
        self.assertTrue(body["message"].startswith("LookupError"))

    def test_settings(self):
        self.assertEqual(self.mod.settings({"RECORD_TYPES": "a, mx"}, cfg={})["record_types"], ["A", "MX"])


class SshBannerScannerTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_scanner("ssh-banner-scanner")
        self.opts = {"port": 22, "timeout": 1}

    def test_classify(self):
        self.assertEqual([f[0] for f in self.mod.classify("SSH-2.0-OpenSSH_9.6")], ["SAMMA-SSH-BANNER"])
        old = [f[0] for f in self.mod.classify("SSH-2.0-OpenSSH_7.4")]
        self.assertEqual(old, ["SAMMA-SSH-VERSION-OUTDATED", "SAMMA-SSH-BANNER"])
        v1 = [f[0] for f in self.mod.classify("SSH-1.99-OpenSSH_8.9p1 Ubuntu-3")]
        self.assertEqual(v1, ["SAMMA-SSH-PROTOCOL-V1", "SAMMA-SSH-BANNER"])
        self.assertEqual(self.mod.parse_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3")["software"], "OpenSSH_8.9p1")
        self.assertEqual(self.mod.classify(""), [])

    def test_banner_read(self):
        class Sock(object):
            def recv(self, n):
                return b"SSH-2.0-OpenSSH_7.9p1 Debian-10\r\n"

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        _c, findings, _b = execute(
            "ssh-banner-scanner",
            lambda run: self.mod.scan(run, self.opts, connect=lambda h, p, t: (Sock(), V4)))
        self.assertEqual(ids(findings), ["SAMMA-SSH-VERSION-OUTDATED", "SAMMA-SSH-BANNER"])
        self.assertEqual(findings[0]["endpoint"], {"host": "example.com", "port": 22, "scheme": "ssh"})
        self.assertEqual(findings[0]["raw"]["software"], "OpenSSH_7.9p1")
        self.assertEqual(findings[0]["raw"]["address"], {"address": "192.0.2.10", "family": "ipv4"})

    def test_closed_port_is_an_empty_success(self):
        def refused(h, p, t):
            raise ConnectionRefusedError(111, "refused")
        code, findings, body = execute("ssh-banner-scanner", lambda run: self.mod.scan(run, self.opts, connect=refused))
        self.assertEqual((code, findings, body["outcome"]), (0, [], "succeeded"))

    def test_unresolvable_is_a_failed_run(self):
        def gai(h, p, t):
            raise socket.gaierror(-2, "unknown")
        code, _f, body = execute("ssh-banner-scanner", lambda run: self.mod.scan(run, self.opts, connect=gai))
        self.assertEqual((code, body["outcome"]), (1, "failed"))


class WhoisScannerTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_scanner("whois-scanner")
        self.now = datetime(2026, 10, 24, tzinfo=timezone.utc)

    def record(self, days):
        return {"registrar": "R", "creation_date": "1995-08-14 04:00:00",
                "expiration_date": "x", "expiration": self.now + timedelta(days=days),
                "name_servers": ["a.iana-servers.net"]}

    def test_classify(self):
        self.assertEqual([f[0] for f in self.mod.classify(self.record(200), self.now)], ["SAMMA-WHOIS-RECORD"])
        self.assertEqual([f[0] for f in self.mod.classify(self.record(20), self.now)],
                         ["SAMMA-WHOIS-DOMAIN-EXPIRING", "SAMMA-WHOIS-RECORD"])
        self.assertEqual([f[0] for f in self.mod.classify(self.record(-1), self.now)],
                         ["SAMMA-WHOIS-DOMAIN-EXPIRED", "SAMMA-WHOIS-RECORD"])

    def test_scan(self):
        _c, findings, _b = execute("whois-scanner", lambda run: self.mod.scan(run, lookup=lambda t: self.record(400)))
        self.assertEqual(findings[0]["endpoint"]["scheme"], "whois")
        self.assertEqual(findings[0]["raw"]["name_servers"], ["a.iana-servers.net"])
        self.assertNotIn("expiration", findings[0]["raw"], "the datetime stays out of raw")

    def test_lookup_error_fails_the_run(self):
        def boom(t):
            raise RuntimeError("whois server refused")
        code, _f, body = execute("whois-scanner", lambda run: self.mod.scan(run, lookup=boom))
        self.assertEqual((code, body["outcome"], body["message"]), (1, "failed", "RuntimeError: whois server refused"))

    def test_date_helpers(self):
        when = datetime(2027, 1, 1)
        self.assertEqual(self.mod.as_datetime([when]).tzinfo, timezone.utc)
        self.assertIsNone(self.mod.as_datetime("2027-01-01"))
        self.assertEqual(self.mod.as_text(["a", "b"]), "a")


class TracerouteScannerTest(unittest.TestCase):
    SAMPLE = ("traceroute to example.com (93.184.216.34), 30 hops max, 60 byte packets\n"
              " 1  10.0.0.1  1.234 ms\n"
              " 2  *\n"
              " 3  93.184.216.34  12.5 ms\n")

    def setUp(self):
        self.mod = load_scanner("traceroute-scanner")

    def test_parse(self):
        hops = self.mod.parse(self.SAMPLE)
        self.assertEqual([h["ip"] for h in hops], ["10.0.0.1", None, "93.184.216.34"])

    def test_scan(self):
        class Result(object):
            returncode = 0
            stdout = self.SAMPLE
            stderr = ""
        calls = []

        def runner(cmd, **kwargs):
            calls.append(cmd)
            return Result()
        opts = {"max_hops": 15, "timeout": 2}
        _c, findings, _b = execute("traceroute-scanner", lambda run: self.mod.scan(run, opts, runner=runner))
        self.assertEqual(calls[0], ["traceroute", "-n", "-q", "1", "-w", "2", "-m", "15", "--", "example.com"])
        self.assertEqual(ids(findings), ["SAMMA-TRACEROUTE-PATH"])
        self.assertTrue(findings[0]["raw"]["reached"])
        self.assertIn("2 *", findings[0]["evidence"])

    def test_no_hops_fails_the_run(self):
        class Result(object):
            returncode = 2
            stdout = ""
            stderr = "traceroute: unknown host\n"
        code, _f, body = execute("traceroute-scanner",
                                 lambda run: self.mod.scan(run, {"max_hops": 3, "timeout": 1}, runner=lambda c, **k: Result()))
        self.assertEqual((code, body["outcome"]), (1, "failed"))
        self.assertIn("unknown host", body["message"])


class WafScannerTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_scanner("waf-scanner")
        self.opts = {"https": True, "port": 443, "timeout": 1, "user_agent": "t"}

    def test_fingerprint_cloudflare(self):
        name, strong, indicators = self.mod.fingerprint(
            {"cf-ray": "abc", "server": "cloudflare"}, ["__cf_bm=xyz; Path=/"], "")
        self.assertEqual((name, strong), ("Cloudflare", True))
        self.assertEqual(len(indicators), 3)

    def test_detected_evidence_names_indicators_without_values(self):
        def fetch_(target, opts, path):
            if path == "/":
                return 200, [("CF-RAY", "secret-ray-id"), ("Set-Cookie", "__cf_bm=tokenvalue; Path=/")], "<html>"
            return 403, [], "blocked"
        _c, findings, _b = execute("waf-scanner", lambda run: self.mod.scan(run, self.opts, fetch_=fetch_))
        self.assertEqual(ids(findings), ["SAMMA-WAF-DETECTED"])
        evidence = findings[0]["evidence"]
        self.assertIn("Cloudflare (confidence confirmed)", evidence)
        self.assertIn("header cf-ray", evidence)
        self.assertIn("3 of 3 probes blocked", evidence)
        self.assertNotIn("secret-ray-id", evidence)
        self.assertNotIn("tokenvalue", evidence)
        self.assertNotIn("<html>", str(findings[0]["raw"]))
        self.assertEqual(findings[0]["raw"]["waf_confidence"], "confirmed")

    def test_not_detected(self):
        _c, findings, _b = execute("waf-scanner",
                                   lambda run: self.mod.scan(run, self.opts, fetch_=lambda t, o, p: (200, [("Server", "nginx")], "ok")))
        self.assertEqual(ids(findings), ["SAMMA-WAF-NOT-DETECTED"])
        self.assertEqual(findings[0]["severity"], "LOW")
        self.assertIn("0 of 3 probes blocked", findings[0]["evidence"])

    def test_baseline_failure_fails_the_run(self):
        def fetch_(t, o, p):
            raise ConnectionResetError("reset")
        code, _f, body = execute("waf-scanner", lambda run: self.mod.scan(run, self.opts, fetch_=fetch_))
        self.assertEqual((code, body["outcome"]), (1, "failed"))

    def test_probe_failures_do_not_fail_the_run(self):
        def fetch_(target, opts, path):
            if path == "/":
                return 200, [], ""
            raise socket.timeout("slow")
        code, findings, _b = execute("waf-scanner", lambda run: self.mod.scan(run, self.opts, fetch_=fetch_))
        self.assertEqual(code, 0)
        self.assertEqual(findings[0]["raw"]["active_probes"][0]["error"], "TimeoutError: slow")


class HttpCookiesScannerTest(unittest.TestCase):
    ORIGIN = "https://samma-cors-probe.invalid"

    def setUp(self):
        self.mod = load_scanner("http-cookies-scanner")
        self.opts = {"https": True, "port": 443, "timeout": 1}

    def run_scan(self, headers, opts=None, status=200):
        seen = {}

        def fetch_(target, o, origin):
            seen["origin"] = origin
            return status, headers
        code, findings, _b = execute("http-cookies-scanner",
                                     lambda run: self.mod.scan(run, opts or self.opts, fetch_=fetch_))
        return code, findings, seen

    def test_parse_cookies_keeps_names_and_flags_only(self):
        cookies = self.mod.parse_cookies([
            ("Set-Cookie", "sid=topsecretvalue; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ("set-cookie", "pref=dark"),
            ("Server", "nginx")])
        self.assertEqual(cookies, [
            {"name": "sid", "secure": True, "httponly": True, "samesite": "lax"},
            {"name": "pref", "secure": False, "httponly": False, "samesite": None}])
        self.assertNotIn("topsecretvalue", str(cookies))

    def test_missing_flags_are_reported_once_each_with_names(self):
        found = dict(self.mod.classify(self.mod.parse_cookies([
            ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2; Secure; HttpOnly; SameSite=None")]),
            None, False, True))
        self.assertEqual(list(found), ["SAMMA-COOKIES-NO-SECURE", "SAMMA-COOKIES-NO-HTTPONLY",
                                       "SAMMA-COOKIES-NO-SAMESITE", "SAMMA-COOKIES-OBSERVED"])
        for check_id in list(found)[:3]:
            self.assertIn("1 cookie(s)", found[check_id])
            self.assertIn(": a", found[check_id])

    def test_secure_is_not_judged_over_plain_http(self):
        cookies = self.mod.parse_cookies([("Set-Cookie", "a=1; HttpOnly; SameSite=Lax")])
        found = [f[0] for f in self.mod.classify(cookies, None, False, False)]
        self.assertEqual(found, ["SAMMA-COOKIES-OBSERVED"])

    def test_cors_wildcard_or_reflected_with_credentials_is_high(self):
        for origin in ("*", self.ORIGIN):
            found = [f[0] for f in self.mod.classify([], origin, True, True)]
            self.assertEqual(found, ["SAMMA-CORS-WILDCARD-CREDENTIALS", "SAMMA-COOKIES-OBSERVED"])

    def test_cors_reflected_without_credentials(self):
        found = [f[0] for f in self.mod.classify([], self.ORIGIN, False, True)]
        self.assertEqual(found, ["SAMMA-CORS-REFLECTED-ORIGIN", "SAMMA-COOKIES-OBSERVED"])

    def test_cors_wildcard_alone_and_other_origin_are_fine(self):
        for origin in ("*", "https://app.example.com", None):
            found = [f[0] for f in self.mod.classify([], origin, False, True)]
            self.assertEqual(found, ["SAMMA-COOKIES-OBSERVED"])
        found = [f[0] for f in self.mod.classify([], "https://app.example.com", True, True)]
        self.assertEqual(found, ["SAMMA-COOKIES-OBSERVED"])

    def test_scan_sends_foreign_origin_and_keeps_no_values(self):
        headers = [("Set-Cookie", "sid=topsecretvalue; Path=/"),
                   ("Access-Control-Allow-Origin", self.ORIGIN),
                   ("Access-Control-Allow-Credentials", "true"),
                   ("Authorization", "Bearer leaked"), ("X-Token", "tok")]
        code, findings, seen = self.run_scan(headers)
        self.assertEqual(code, 0)
        self.assertEqual(seen["origin"], self.ORIGIN)
        self.assertEqual(ids(findings), [
            "SAMMA-COOKIES-NO-SECURE", "SAMMA-COOKIES-NO-HTTPONLY", "SAMMA-COOKIES-NO-SAMESITE",
            "SAMMA-CORS-WILDCARD-CREDENTIALS", "SAMMA-COOKIES-OBSERVED"])
        self.assertEqual([f["severity"] for f in findings], ["MEDIUM", "LOW", "LOW", "HIGH", "INFO"])
        self.assertEqual(findings[0]["endpoint"], {"host": "example.com", "port": 443, "scheme": "https"})
        blob = str([(f["evidence"], f["raw"]) for f in findings])
        for secret in ("topsecretvalue", "leaked", "tok"):
            self.assertNotIn(secret, blob.replace("token", ""))
        for f in findings:
            self.assertLessEqual(len(f["evidence"].encode()), 1024)

    def test_many_cookies_stay_under_the_evidence_cap(self):
        headers = [("Set-Cookie", "c%03d=%s" % (i, "v" * 300)) for i in range(200)]
        _c, findings, _s = self.run_scan(headers)
        for f in findings:
            self.assertLessEqual(len(f["evidence"].encode()), 1024)
        self.assertIn("(+180 more)", findings[0]["evidence"])

    def test_clean_response_is_inventory_only(self):
        headers = [("Set-Cookie", "sid=x; Secure; HttpOnly; SameSite=Strict")]
        _c, findings, _s = self.run_scan(headers)
        self.assertEqual(ids(findings), ["SAMMA-COOKIES-OBSERVED"])

    def test_fetch_error_fails_the_run(self):
        def fetch_(target, o, origin):
            raise socket.timeout("slow")
        code, findings, body = execute("http-cookies-scanner",
                                       lambda run: self.mod.scan(run, self.opts, fetch_=fetch_))
        self.assertNotEqual(code, 0)
        self.assertEqual(findings, [])

    def test_settings_default_to_https_443(self):
        self.assertEqual(self.mod.settings({}, {})["https"], True)
        self.assertEqual(self.mod.settings({}, {})["port"], 443)
        opts = self.mod.settings({"HTTPS": "false"}, {})
        self.assertEqual((opts["https"], opts["port"]), (False, 80))
