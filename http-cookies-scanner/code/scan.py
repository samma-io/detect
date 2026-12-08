"""http-cookies-scanner: cookie flags and CORS policy of one response.

One GET of ``/`` carrying a foreign ``Origin`` header. Every Set-Cookie is
parsed for Secure, HttpOnly and SameSite, and Access-Control-Allow-Origin /
Access-Control-Allow-Credentials say whether the foreign origin was trusted.
Cookie NAMES and FLAGS are recorded, never values; no other header is kept.
"""

import http.client
import os

import samma_finding
from samma_finding import config

SCANNER = "http-cookies-scanner"
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "config.yaml")

# A reserved TLD: nothing real can ever be served from it.
PROBE_ORIGIN = "https://samma-cors-probe.invalid"
MAX_NAMES = 20
NAME_PREVIEW = 60


def settings(environ=None, cfg=None):
    """Environment > config.yaml > defaults. Cookies are judged over HTTPS by
    default; the port follows the scheme (samma_finding.config.endpoint)."""
    env = os.environ if environ is None else environ
    section = config.section("http-cookies-scanner", CONFIG_PATH, cfg)
    https, port = config.endpoint(env, section, default_https=True)
    return {
        "https": https,
        "port": port,
        "timeout": float(config.setting(env, section, "timeout", 5)),
    }


def fetch(target, opts, origin=PROBE_ORIGIN):
    """``(status_code, [(header, value)])`` for ``GET /`` with an Origin
    header; the body is never read. Errors propagate."""
    if opts["https"]:
        conn = http.client.HTTPSConnection(target, opts["port"], timeout=opts["timeout"])
    else:
        conn = http.client.HTTPConnection(target, opts["port"], timeout=opts["timeout"])
    try:
        conn.request("GET", "/", headers={"Origin": origin, "User-Agent": "samma-io-cookies-scanner/1.0"})
        resp = conn.getresponse()
        return resp.status, resp.getheaders()
    finally:
        conn.close()


def parse_cookies(headers):
    """``[{"name", "secure", "httponly", "samesite"}]`` from Set-Cookie
    headers. Values are dropped here and never leave this function."""
    cookies = []
    for key, value in headers:
        if key.lower() != "set-cookie":
            continue
        parts = [p.strip() for p in str(value).split(";")]
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        flags = {"name": name[:NAME_PREVIEW], "secure": False, "httponly": False, "samesite": None}
        for attr in parts[1:]:
            attr_name, _eq, attr_value = attr.partition("=")
            attr_name = attr_name.strip().lower()
            if attr_name == "secure":
                flags["secure"] = True
            elif attr_name == "httponly":
                flags["httponly"] = True
            elif attr_name == "samesite":
                flags["samesite"] = attr_value.strip().lower() or None
        cookies.append(flags)
    return cookies


def parse_cors(headers):
    """``(allow_origin, allow_credentials)``; credentials is a bool."""
    allow_origin = None
    credentials = False
    for key, value in headers:
        lowered = key.lower()
        if lowered == "access-control-allow-origin":
            allow_origin = str(value).strip()
        elif lowered == "access-control-allow-credentials":
            credentials = str(value).strip().lower() == "true"
    return allow_origin, credentials


def _names(cookies):
    names = [c["name"] for c in cookies]
    shown = ", ".join(names[:MAX_NAMES])
    return shown + (" (+%d more)" % (len(names) - MAX_NAMES) if len(names) > MAX_NAMES else "")


def classify(cookies, allow_origin, credentials, https, origin=PROBE_ORIGIN):
    """``[(check_id, evidence)]``. Secure is only judged over HTTPS, where a
    browser can honour it."""
    findings = []
    if https:
        bad = [c for c in cookies if not c["secure"]]
        if bad:
            findings.append(("SAMMA-COOKIES-NO-SECURE",
                             "%d cookie(s) set over https without Secure: %s" % (len(bad), _names(bad))))
    bad = [c for c in cookies if not c["httponly"]]
    if bad:
        findings.append(("SAMMA-COOKIES-NO-HTTPONLY",
                         "%d cookie(s) without HttpOnly: %s" % (len(bad), _names(bad))))
    bad = [c for c in cookies if not c["samesite"]]
    if bad:
        findings.append(("SAMMA-COOKIES-NO-SAMESITE",
                         "%d cookie(s) without SameSite: %s" % (len(bad), _names(bad))))
    reflected = allow_origin is not None and allow_origin == origin
    wildcard = allow_origin == "*"
    if (reflected or wildcard) and credentials:
        findings.append(("SAMMA-CORS-WILDCARD-CREDENTIALS",
                         "access-control-allow-origin: %s with access-control-allow-credentials: true"
                         % ("* (wildcard)" if wildcard else "the foreign Origin sent by the scanner (reflected)")))
    elif reflected:
        findings.append(("SAMMA-CORS-REFLECTED-ORIGIN",
                         "access-control-allow-origin echoes the foreign Origin sent by the scanner"))
    summary = "%d cookie(s)" % len(cookies)
    if cookies:
        summary += ": " + "; ".join(
            "%s [%s]" % (c["name"], ",".join(
                [f for f, on in (("Secure", c["secure"]), ("HttpOnly", c["httponly"])) if on]
                + (["SameSite=%s" % c["samesite"]] if c["samesite"] else [])) or "no flags")
            for c in cookies[:MAX_NAMES])
        if len(cookies) > MAX_NAMES:
            summary += " (+%d more)" % (len(cookies) - MAX_NAMES)
    summary += "; cors allow-origin: %s, allow-credentials: %s" % (
        allow_origin if allow_origin is not None else "not sent", "true" if credentials else "not true")
    findings.append(("SAMMA-COOKIES-OBSERVED", summary))
    return findings


def scan(run, opts=None, fetch_=None):
    opts = opts or settings()
    status_code, headers = (fetch_ or fetch)(run.target, opts, PROBE_ORIGIN)
    cookies = parse_cookies(headers)
    allow_origin, credentials = parse_cors(headers)
    scheme = "https" if opts["https"] else "http"
    endpoint = run.endpoint(port=opts["port"], scheme=scheme)
    raw = {"host": run.target, "port": opts["port"], "https": opts["https"],
           "status_code": status_code, "type": "HTTPCookies",
           "cookies": cookies,  # names and flags only
           "cors": {"allow_origin": allow_origin, "allow_credentials": credentials,
                    "probe_origin": PROBE_ORIGIN}}
    for check_id, evidence in classify(cookies, allow_origin, credentials, opts["https"]):
        run.finding(check_id, endpoint, evidence=evidence, raw=raw)


if __name__ == "__main__":
    samma_finding.main(SCANNER, scan)
