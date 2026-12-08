"""http-headers-scanner: which security headers one response carries.

One HEAD request to ``/``; each missing header is a finding, and one INFO
record keeps the inventory of what was present. The values of CSP, HSTS and
Referrer-Policy are judged too, and Server / X-Powered-By are checked for a
disclosed product version. HSTS is only judged over HTTPS, where browsers
honour it.

A small fixed set of extra paths (``EXTRA_PATHS``) gets the same header
checks after following same-host redirects, under a hard request cap
(``MAX_REQUESTS``). Findings carry the path and are emitted against the
endpoint (host, port, scheme) that answered. Only the checked headers are
read; no body is downloaded and no other header (Set-Cookie, Authorization)
is ever stored.
"""

import http.client
import os
import re
from urllib.parse import urlsplit

import samma_finding
from samma_finding import config

SCANNER = "http-headers-scanner"
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "config.yaml")

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-xss-protection",
]

MISSING_CHECKS = {
    "content-security-policy": "SAMMA-HEADERS-CSP-MISSING",
    "x-content-type-options": "SAMMA-HEADERS-X-CONTENT-TYPE-OPTIONS-MISSING",
    "x-frame-options": "SAMMA-HEADERS-X-FRAME-OPTIONS-MISSING",
    "referrer-policy": "SAMMA-HEADERS-REFERRER-POLICY-MISSING",
    "permissions-policy": "SAMMA-HEADERS-PERMISSIONS-POLICY-MISSING",
}

VALUE_PREVIEW = 120

# Paths checked besides "/", only for the header checks.
EXTRA_PATHS = ("/login", "/api")
# Hard cap on HEAD requests per scan, "/" and every redirect hop included.
MAX_REQUESTS = 8
MAX_REDIRECTS = 3
REDIRECT_CODES = (301, 302, 303, 307, 308)

HSTS_MIN_MAX_AGE = 15552000  # 180 days
PERMISSIVE_REFERRER = ("unsafe-url", "no-referrer-when-downgrade")
CSP_WEAK_SOURCES = {"'unsafe-inline'": "unsafe-inline", "'unsafe-eval'": "unsafe-eval",
                    "*": "wildcard", "data:": "data:"}
# product/1.2.3, product/2, or "product 1.2" (a bare product name is not a version)
VERSION_DISCLOSURE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*(?:/v?\d+(?:\.\d+)*|\s+v?\d+\.\d+)")


def settings(environ=None, cfg=None):
    """Environment > config.yaml > defaults. The port follows the scheme:
    HTTPS=True without PORT means 443, never the port config.yaml lists for
    plain HTTP (samma_finding.config.endpoint)."""
    env = os.environ if environ is None else environ
    section = config.section("http-headers-scanner", CONFIG_PATH, cfg)
    https, port = config.endpoint(env, section, default_https=False)
    return {
        "https": https,
        "port": port,
        "timeout": float(config.setting(env, section, "timeout", 5)),
    }


def fetch(target, opts, path="/"):
    """``(status_code, {header: value}, location)`` for ``HEAD <path>``.

    Errors propagate. Only the status line and headers are read (HEAD has
    no body); ``location`` is the redirect target, else ``None``.
    """
    return _head(target, opts["https"], opts["port"], path, opts["timeout"])


def _head(target, https, port, path, timeout):
    if https:
        conn = http.client.HTTPSConnection(target, port, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(target, port, timeout=timeout)
    try:
        conn.request("HEAD", path)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.getheader("Location")
    finally:
        conn.close()


def next_hop(target, https, port, path, location):
    """Where a redirect to ``location`` leads: ``(https, port, path)``, or
    ``None`` when it leaves the target host or the scheme is not http(s)."""
    parts = urlsplit(location)
    if parts.scheme and parts.scheme.lower() not in ("http", "https"):
        return None
    if parts.hostname and parts.hostname.lower() != str(target).lower():
        return None
    try:
        parsed_port = parts.port
    except ValueError:
        return None
    if parts.scheme:
        new_https = parts.scheme.lower() == "https"
        new_port = parsed_port or (443 if new_https else 80)
    else:
        new_https, new_port = https, port
    new_path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    if not parts.scheme and not parts.netloc and not new_path.startswith("/"):
        base = path.split("?")[0].rsplit("/", 1)[0]
        new_path = base + "/" + new_path
    return new_https, new_port, new_path


def probe(target, opts, path, budget, head=None):
    """Follow same-host redirects from ``path``.

    Returns ``(final, requests_used)`` where ``final`` is ``(status, headers,
    https, port, path)`` or ``None`` when the chain left the host, looped, or
    ran out of ``budget``. ``head(target, https, port, path, timeout)`` is
    injectable for tests.
    """
    head = head or _head
    https, port = opts["https"], opts["port"]
    used = 0
    for _ in range(MAX_REDIRECTS + 1):
        if used >= budget:
            return None, used
        status, headers, location = head(target, https, port, path, opts["timeout"])
        used += 1
        if status not in REDIRECT_CODES or not location:
            return (status, headers, https, port, path), used
        hop = next_hop(target, https, port, path, location)
        if hop is None:
            return None, used
        https, port, path = hop
    return None, used


def _preview(value):
    value = " ".join(str(value).split())
    return value if len(value) <= VALUE_PREVIEW else value[:VALUE_PREVIEW] + "..."


def classify_csp(value):
    """Weak sources in the script policy of a CSP: ``[reason]``, empty if fine.

    ``script-src`` governs scripts, ``default-src`` only when it is absent.
    ``'unsafe-inline'`` is ignored by browsers next to a nonce, hash or
    ``'strict-dynamic'``, so it is not flagged then.
    """
    directives = {}
    for part in str(value).split(";"):
        tokens = part.split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    name = "script-src" if "script-src" in directives else "default-src"
    sources = directives.get(name)
    if sources is None:
        return []
    neutralised = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or t == "'strict-dynamic'"
                      for t in sources)
    reasons = []
    for token in sources:
        reason = CSP_WEAK_SOURCES.get(token)
        if reason and not (reason == "unsafe-inline" and neutralised) and reason not in reasons:
            reasons.append(reason)
    return ["%s allows %s" % (name, r) for r in reasons]


def classify_hsts(value):
    """``(max_age or None, include_subdomains)`` from a Strict-Transport-Security value."""
    max_age, subdomains = None, False
    for part in str(value).split(";"):
        key, _, val = part.strip().partition("=")
        key = key.strip().lower()
        if key == "max-age":
            digits = val.strip().strip('"')
            max_age = int(digits) if digits.isdigit() else None
        elif key == "includesubdomains":
            subdomains = True
    return max_age, subdomains


def classify_referrer_policy(value):
    """The permissive policy in effect, or ``None``. The last token a browser
    understands wins, so earlier tokens are fallbacks."""
    tokens = [t.strip().lower() for t in str(value).split(",") if t.strip()]
    if tokens and tokens[-1] in PERMISSIVE_REFERRER:
        return tokens[-1]
    return None


def classify_disclosure(value):
    """The ``product/version`` string found in a Server / X-Powered-By value, or ``None``."""
    match = VERSION_DISCLOSURE.search(str(value))
    return match.group(0) if match else None


def classify_values(headers, https):
    """Value findings ``[(check_id, evidence, header)]`` for the headers present."""
    findings = []
    csp = headers.get("content-security-policy")
    if csp:
        reasons = classify_csp(csp)
        if reasons:
            findings.append(("SAMMA-HEADERS-CSP-WEAK",
                             "content-security-policy: %s (%s)" % ("; ".join(reasons), _preview(csp)),
                             "content-security-policy"))
    hsts = headers.get("strict-transport-security")
    if https and hsts is not None:
        max_age, subdomains = classify_hsts(hsts)
        if max_age is None or max_age < HSTS_MIN_MAX_AGE:
            what = "no valid max-age" if max_age is None else "max-age=%d" % max_age
            findings.append(("SAMMA-HEADERS-HSTS-MAX-AGE-SHORT",
                             "strict-transport-security: %s, below %d seconds (%s)"
                             % (what, HSTS_MIN_MAX_AGE, _preview(hsts)),
                             "strict-transport-security"))
        if not subdomains:
            findings.append(("SAMMA-HEADERS-HSTS-INCLUDE-SUBDOMAINS-MISSING",
                             "strict-transport-security lacks includeSubDomains (%s)" % _preview(hsts),
                             "strict-transport-security"))
    referrer = headers.get("referrer-policy")
    if referrer:
        policy = classify_referrer_policy(referrer)
        if policy:
            findings.append(("SAMMA-HEADERS-REFERRER-POLICY-PERMISSIVE",
                             "referrer-policy: %s is permissive (%s)" % (policy, _preview(referrer)),
                             "referrer-policy"))
    for header, check_id in (("server", "SAMMA-HEADERS-SERVER-VERSION-DISCLOSED"),
                             ("x-powered-by", "SAMMA-HEADERS-X-POWERED-BY-DISCLOSED")):
        value = headers.get(header)
        found = classify_disclosure(value) if value else None
        if found:
            findings.append((check_id, "%s discloses a version: %s" % (header, _preview(found)), header))
    return findings


def classify(headers, https, status_code=None, summary=True):
    """``[(check_id, evidence, header)]``; ``header`` is ``None`` for the summary,
    which ``summary=False`` leaves out (extra paths)."""
    findings = []
    where = "response status %s" % status_code if status_code is not None else "response"
    if https and "strict-transport-security" not in headers:
        findings.append(("SAMMA-HEADERS-HSTS-MISSING",
                         "strict-transport-security not present (%s)" % where,
                         "strict-transport-security"))
    csp = headers.get("content-security-policy") or ""
    for header, check_id in MISSING_CHECKS.items():
        if header in headers:
            continue
        if header == "x-frame-options" and "frame-ancestors" in csp.lower():
            continue  # CSP frame-ancestors supersedes X-Frame-Options
        findings.append((check_id, "%s not present (%s)" % (header, where), header))
    xss = headers.get("x-xss-protection")
    if xss is not None and str(xss).strip().startswith("1"):
        findings.append(("SAMMA-HEADERS-X-XSS-PROTECTION-ENABLED",
                         "x-xss-protection: %s" % _preview(xss), "x-xss-protection"))
    findings.extend(classify_values(headers, https))
    if not summary:
        return findings
    present = [h for h in SECURITY_HEADERS if h in headers]
    missing = [h for h in SECURITY_HEADERS if h not in headers]
    summary = "%s; present: %s; missing: %s" % (
        where,
        ", ".join("%s=%s" % (h, _preview(headers[h])) for h in present) or "none",
        ", ".join(missing) or "none",
    )
    findings.append(("SAMMA-HEADERS-OBSERVED", summary, None))
    return findings


def _emit(run, findings, headers, base, endpoint, path):
    for check_id, evidence, header in findings:
        raw = dict(base)
        raw["path"] = path
        if header is None:
            raw["headers"] = {h: headers.get(h) for h in SECURITY_HEADERS}
        else:
            raw.update({"header": header, "present": header in headers,
                        "value": headers.get(header)})
        if path != "/":
            evidence = "%s %s" % (path, evidence)
        run.finding(check_id, endpoint, evidence=evidence, raw=raw)


def checkable(status):
    """An extra path is judged unless it does not exist or the server failed."""
    return status not in (404, 410) and status < 500


def scan(run, opts=None, fetch_=None, head_=None):
    opts = opts or settings()
    status_code, headers, _location = (fetch_ or fetch)(run.target, opts)
    scheme = "https" if opts["https"] else "http"
    endpoint = run.endpoint(port=opts["port"], scheme=scheme)
    base = {"host": run.target, "port": opts["port"], "https": opts["https"],
            "status_code": status_code, "type": "HTTPHeaders"}
    _emit(run, classify(headers, opts["https"], status_code), headers, base, endpoint, "/")

    budget = MAX_REQUESTS - 1
    seen = {(opts["https"], opts["port"], "/")}
    for path in EXTRA_PATHS:
        if budget <= 0:
            break
        final, used = probe(run.target, opts, path, budget, head=head_)
        budget -= used
        if final is None:
            continue
        status, extra_headers, https, port, final_path = final
        if (https, port, final_path) in seen or not checkable(status):
            continue
        seen.add((https, port, final_path))
        extra_base = dict(base, port=port, https=https, status_code=status)
        extra_endpoint = run.endpoint(port=port, scheme="https" if https else "http")
        _emit(run, classify(extra_headers, https, status, summary=False),
              extra_headers, extra_base, extra_endpoint, final_path)


if __name__ == "__main__":
    samma_finding.main(SCANNER, scan)
