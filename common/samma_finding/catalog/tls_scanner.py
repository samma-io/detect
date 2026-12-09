"""Checks for tls-scanner. The scanner makes a default handshake, then probes
each protocol version from TLS 1.0 to 1.3 and lists the cipher suites the
server accepts for each, so a protocol or cipher finding describes what the
server accepts, not only what one client negotiates."""

PREFIX = "SAMMA-TLS-"

DEPRECATED_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
# Tokens of an OpenSSL cipher name that mark it as weak.
WEAK_CIPHER_TOKENS = ("RC4", "RC2", "DES", "3DES", "NULL", "EXP", "EXPORT", "MD5",
                      "ADH", "AECDH", "ANON")
EXPIRY_WARNING_DAYS = 14
# Smallest acceptable public key: RSA bits, EC curve bits.
MIN_KEY_BITS = {"RSA": 2048, "EC": 224}

_TLS_CHEAT_SHEET = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"

CHECKS = {
    "SAMMA-TLS-PROTOCOL-DEPRECATED": {
        "severity": "HIGH",
        "title": "Deprecated TLS protocol version negotiated",
        "remediation": "Disable SSLv3, TLS 1.0 and TLS 1.1 in the ingress controller or "
                       "server TLS options and allow TLS 1.2 and 1.3 only.",
        "references": [
            "https://datatracker.ietf.org/doc/html/rfc8996",
            _TLS_CHEAT_SHEET,
        ],
    },
    "SAMMA-TLS-CIPHER-WEAK": {
        "severity": "MEDIUM",
        "title": "Weak cipher suite negotiated",
        "remediation": "Remove RC4, DES, 3DES, NULL, export and anonymous cipher suites "
                       "and suites with MD5 from the server cipher list; prefer "
                       "AEAD suites with forward secrecy.",
        "references": [
            "https://datatracker.ietf.org/doc/html/rfc7465",
            _TLS_CHEAT_SHEET,
        ],
    },
    "SAMMA-TLS-CERT-EXPIRED": {
        "severity": "HIGH",
        "title": "TLS certificate has expired",
        "remediation": "Renew the certificate and reload the server or ingress. "
                       "Automate renewal (for example with cert-manager) so this "
                       "does not recur.",
        "references": [_TLS_CHEAT_SHEET],
    },
    "SAMMA-TLS-CERT-EXPIRING": {
        "severity": "MEDIUM",
        "title": "TLS certificate expires within 14 days",
        "remediation": "Renew the certificate before it expires and check that "
                       "automated renewal is working.",
        "references": [_TLS_CHEAT_SHEET],
    },
    "SAMMA-TLS-CERT-INVALID": {
        "severity": "HIGH",
        "title": "TLS certificate failed verification",
        "remediation": "Serve a certificate issued by a trusted CA whose subject or "
                       "subject alternative names match the hostname, with the full "
                       "intermediate chain.",
        "references": [_TLS_CHEAT_SHEET],
    },
    "SAMMA-TLS-SAN-MISMATCH": {
        "severity": "HIGH",
        "title": "TLS certificate does not name the host",
        "remediation": "Issue a certificate whose subject alternative names include "
                       "the hostname (or IP address) clients connect to.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc6125", _TLS_CHEAT_SHEET],
    },
    "SAMMA-TLS-KEY-WEAK": {
        "severity": "HIGH",
        "title": "TLS certificate public key is too small",
        "remediation": "Reissue the certificate with an RSA key of at least 2048 bits "
                       "or an elliptic-curve key of P-256 or larger.",
        "references": ["https://www.keylength.com/", _TLS_CHEAT_SHEET],
    },
    "SAMMA-TLS-NO-PFS": {
        "severity": "LOW",
        "title": "Cipher suites without forward secrecy are accepted",
        "remediation": "Remove static RSA key exchange suites and keep only ECDHE or "
                       "DHE suites (TLS 1.3 always has forward secrecy).",
        "references": [_TLS_CHEAT_SHEET],
    },
    "SAMMA-TLS-NO-TLS13": {
        "severity": "LOW",
        "title": "TLS 1.3 is not supported",
        "remediation": "Enable TLS 1.3 in the server or ingress controller alongside "
                       "TLS 1.2.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc8446", _TLS_CHEAT_SHEET],
    },
    "SAMMA-TLS-SUPPORTED": {
        "severity": "INFO",
        "title": "TLS protocol versions and cipher suites accepted",
        "remediation": "No action is needed. This record keeps the inventory of "
                       "protocol versions and the cipher suites accepted for each.",
        "references": [],
    },
    "SAMMA-TLS-CERTIFICATE": {
        "severity": "INFO",
        "title": "TLS certificate observed",
        "remediation": "No action is needed. This record keeps the certificate "
                       "inventory: issuer, expiry, negotiated protocol and cipher.",
        "references": [],
    },
}
