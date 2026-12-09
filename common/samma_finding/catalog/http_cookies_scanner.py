"""Checks for http-cookies-scanner: cookie flags and CORS policy.

The scanner owns two id namespaces, SAMMA-COOKIES- and SAMMA-CORS-, so this
module lists both in ``PREFIXES``; ``PREFIX`` stays the primary one.
"""

PREFIX = "SAMMA-COOKIES-"
PREFIXES = ("SAMMA-COOKIES-", "SAMMA-CORS-")

_RFC6265 = "https://datatracker.ietf.org/doc/html/rfc6265"
_RFC6265BIS = "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis"
_MDN_COOKIES = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"
_MDN_CORS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"
_OWASP_CORS = "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"

CHECKS = {
    # The scanner cannot tell a session cookie from a preference cookie, so
    # the flag checks cover every cookie. Secure is MEDIUM because a cookie
    # without it travels over any plaintext request to the host and is
    # exposed to a network attacker; HttpOnly and SameSite are LOW because
    # each only limits a second weakness (XSS, CSRF) that must exist first.
    "SAMMA-COOKIES-NO-SECURE": {
        "severity": "MEDIUM",
        "title": "Cookie set over HTTPS without the Secure flag",
        "remediation": "Add the Secure attribute to every cookie set over HTTPS so a "
                       "browser never sends it over plaintext HTTP, and send "
                       "Strict-Transport-Security.",
        "references": [_RFC6265, _MDN_COOKIES],
    },
    "SAMMA-COOKIES-NO-HTTPONLY": {
        "severity": "LOW",
        "title": "Cookie without the HttpOnly flag",
        "remediation": "Add HttpOnly to cookies that page scripts do not need to read, "
                       "above all session and authentication cookies, so an XSS flaw "
                       "cannot steal them.",
        "references": [_RFC6265, _MDN_COOKIES],
    },
    "SAMMA-COOKIES-NO-SAMESITE": {
        "severity": "LOW",
        "title": "Cookie without a SameSite attribute",
        "remediation": "Set SameSite=Lax (or Strict) explicitly on every cookie, and "
                       "SameSite=None only with Secure where cross-site use is "
                       "intended. Browser defaults differ, so do not rely on them.",
        "references": [_RFC6265BIS, _MDN_COOKIES],
    },
    "SAMMA-COOKIES-OBSERVED": {
        "severity": "INFO",
        "title": "Cookies and CORS headers observed",
        "remediation": "No action is needed. This record keeps the cookie names, their "
                       "flags and the CORS answer to a foreign Origin as inventory; "
                       "cookie values are never recorded.",
        "references": [_MDN_COOKIES, _MDN_CORS],
    },
    # HIGH: with credentials true, any site a victim visits can make
    # authenticated cross-origin requests and read the responses.
    "SAMMA-CORS-WILDCARD-CREDENTIALS": {
        "severity": "HIGH",
        "title": "CORS trusts any origin together with credentials",
        "remediation": "Never combine Access-Control-Allow-Credentials: true with a "
                       "wildcard or a reflected Origin. Compare the Origin against an "
                       "explicit allow-list and answer only with a listed origin.",
        "references": [_MDN_CORS, _OWASP_CORS],
    },
    # MEDIUM: any origin can read responses that do not need credentials; the
    # impact depends on what the endpoint exposes (internal or IP-gated data).
    "SAMMA-CORS-REFLECTED-ORIGIN": {
        "severity": "MEDIUM",
        "title": "CORS reflects an arbitrary Origin",
        "remediation": "Do not echo the request Origin back. Answer with a fixed "
                       "allow-list of trusted origins, and send Vary: Origin when the "
                       "answer depends on it.",
        "references": [_MDN_CORS, _OWASP_CORS],
    },
}
