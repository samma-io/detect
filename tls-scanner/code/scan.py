"""tls-scanner: a TLS handshake with the target, then a protocol and cipher survey.

The certificate (validity, key size, names), the negotiated protocol and
cipher become findings; the verification error, when there is one, is
classified too. Then each protocol version from TLS 1.0 to 1.3 is probed on
its own and, up to TLS 1.2, the accepted cipher suites are listed by removing
each accepted suite from the offer until the server refuses. The probes are
plain handshakes: nothing is exploited and no client certificate is sent.
A connection that cannot be made at all ends the run as failed.
"""

import os
import socket
import ssl
from datetime import datetime, timezone

import samma_finding
from samma_finding import certparse, config, netutil
from samma_finding.catalog import tls_scanner as checks

SCANNER = "tls-scanner"
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "config.yaml")

# OpenSSL reasons that mean the server only speaks TLS versions below the
# client's minimum (TLS 1.2), so the handshake fails instead of negotiating.
PROTOCOL_TOO_OLD_REASONS = ("UNSUPPORTED_PROTOCOL", "TLSV1_ALERT_PROTOCOL_VERSION")


def settings(environ=None, cfg=None):
    """Environment > config.yaml > defaults. Always TLS, so there is no
    scheme for the port to follow: PORT, then config.yaml, then 443."""
    env = os.environ if environ is None else environ
    tls = config.section("tls-scanner", CONFIG_PATH, cfg)
    return {
        "port": int(config.setting(env, tls, "port", 443)),
        "timeout": float(config.setting(env, tls, "timeout", 5)),
        "verify_cert": config.truthy(config.setting(env, tls, "verify_cert", True)),
        "enumerate": config.truthy(config.setting(env, tls, "enumerate", True)),
        "max_probes": int(config.setting(env, tls, "max_probes", 100)),
    }


def parse_certificate(cert, now=None):
    """Expiry and names from ``getpeercert()``'s dictionary."""
    now = now or datetime.now(timezone.utc)
    info = {"expires": None, "days_remaining": None, "expired": None,
            "subject_cn": None, "issuer": None}
    not_after_str = cert.get("notAfter")
    if not_after_str:
        not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
        not_after = not_after.replace(tzinfo=timezone.utc)
        info["days_remaining"] = (not_after - now).days
        info["expired"] = info["days_remaining"] < 0
        info["expires"] = not_after.strftime("%Y-%m-%d")
    for field in cert.get("subject", ()):
        for key, value in field:
            if key == "commonName":
                info["subject_cn"] = value
    for field in cert.get("issuer", ()):
        for key, value in field:
            if key == "organizationName":
                info["issuer"] = value
    return info


def is_weak_cipher(name):
    if not name:
        return False
    tokens = name.upper().replace("_", "-").split("-")
    return any(token in checks.WEAK_CIPHER_TOKENS for token in tokens)


PROBE_VERSIONS = (
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)
# OpenSSL cipher string that lets a probe offer legacy suites at all.
LEGACY_CIPHERS = "ALL:COMPLEMENTOFALL:@SECLEVEL=0"


class ProbeUnavailable(Exception):
    """This client cannot test that version (OpenSSL build limits) or the
    network gave no answer: the result is unknown, never a finding."""


def has_forward_secrecy(name):
    """TLS 1.3 suites always do; older ones need an ECDHE or DHE key exchange."""
    return name.upper().startswith(("TLS_", "ECDHE-", "DHE-", "EDH-"))


def classify(observation):
    """``[(check_id, evidence)]`` for one handshake observation.

    ``observation`` has ``protocol``, ``cipher``, ``cert`` (the dict from
    :func:`parse_certificate` or ``None``), ``verify_error`` and
    ``protocol_error`` (strings or ``None``).
    """
    findings = []
    verify_error = observation.get("verify_error")
    if verify_error:
        if "mismatch" in verify_error.lower():
            # reported as SAMMA-TLS-SAN-MISMATCH below, not as a generic failure
            if not observation.get("hostname_mismatch"):
                observation = dict(observation, hostname_mismatch=(
                    "certificate verification failed: %s" % verify_error))
        elif "expired" in verify_error.lower():
            findings.append(("SAMMA-TLS-CERT-EXPIRED",
                             "certificate verification failed: %s" % verify_error))
        else:
            findings.append(("SAMMA-TLS-CERT-INVALID",
                             "certificate verification failed: %s" % verify_error))
    protocol_error = observation.get("protocol_error")
    if protocol_error:
        findings.append(("SAMMA-TLS-PROTOCOL-DEPRECATED",
                         "handshake failed with %s: the server offers no TLS version "
                         "of 1.2 or newer" % protocol_error))
    protocol = observation.get("protocol")
    supported = observation.get("supported")  # {protocol: [cipher, ...]} or None
    if supported is not None:
        old = [v for v in supported if v in checks.DEPRECATED_PROTOCOLS and supported[v]]
        if protocol in checks.DEPRECATED_PROTOCOLS and protocol not in old:
            old.append(protocol)
        if old:
            findings.append(("SAMMA-TLS-PROTOCOL-DEPRECATED", "server accepts %s" % ", ".join(old)))
    elif protocol in checks.DEPRECATED_PROTOCOLS:
        findings.append(("SAMMA-TLS-PROTOCOL-DEPRECATED", "negotiated %s" % protocol))
    cipher = observation.get("cipher")
    if supported is not None:
        weak = sorted({c for ciphers in supported.values() for c in ciphers if is_weak_cipher(c)})
        if is_weak_cipher(cipher) and cipher not in weak:
            weak.append(cipher)
        if weak:
            findings.append(("SAMMA-TLS-CIPHER-WEAK",
                             "server accepts weak cipher suites: %s" % ", ".join(weak)))
        no_pfs = sorted({c for ciphers in supported.values() for c in ciphers
                         if not has_forward_secrecy(c)})
        if no_pfs:
            findings.append(("SAMMA-TLS-NO-PFS",
                             "accepted without forward secrecy: %s" % ", ".join(no_pfs[:8])
                             + (" and %d more" % (len(no_pfs) - 8) if len(no_pfs) > 8 else "")))
        if "TLSv1.3" in supported and not supported["TLSv1.3"]:
            findings.append(("SAMMA-TLS-NO-TLS13", "the server refused a TLS 1.3 handshake"))
    elif is_weak_cipher(cipher):
        findings.append(("SAMMA-TLS-CIPHER-WEAK", "negotiated cipher %s" % cipher))
    key = observation.get("key")
    if key and key.get("bits") and key["bits"] < checks.MIN_KEY_BITS.get(key["type"], 0):
        findings.append(("SAMMA-TLS-KEY-WEAK", "%s key of %d bits (minimum %d)" % (
            key["type"], key["bits"], checks.MIN_KEY_BITS[key["type"]])))
    mismatch = observation.get("hostname_mismatch")
    if mismatch:
        findings.append(("SAMMA-TLS-SAN-MISMATCH", mismatch))
    cert = observation.get("cert")
    if cert:
        days = cert.get("days_remaining")
        if cert.get("expired"):
            findings.append(("SAMMA-TLS-CERT-EXPIRED",
                             "certificate expired on %s (%d days ago)" % (cert["expires"], -days)))
        elif days is not None and days <= checks.EXPIRY_WARNING_DAYS:
            findings.append(("SAMMA-TLS-CERT-EXPIRING",
                             "certificate expires on %s (%d days left)" % (cert["expires"], days)))
    if protocol:
        summary = "protocol=%s cipher=%s" % (protocol, cipher)
        if cert:
            summary += " subject=%s issuer=%s expires=%s days_remaining=%s" % (
                cert.get("subject_cn"), cert.get("issuer"), cert.get("expires"),
                cert.get("days_remaining"))
        if observation.get("key"):
            summary += " key=%s-%s" % (observation["key"]["type"], observation["key"]["bits"])
        findings.append(("SAMMA-TLS-CERTIFICATE", summary))
    if supported is not None:
        parts = []
        for version, _v in PROBE_VERSIONS:
            if version in supported:
                parts.append("%s=%s" % (version, ",".join(supported[version]) or "not offered"))
        findings.append(("SAMMA-TLS-SUPPORTED", " ".join(parts)))
    return findings


def _unverified_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _fetch_der(target, opts, connect):
    """The certificate as DER from an unverified handshake, or ``None``."""
    try:
        sock, _used = connect(target, opts["port"], opts["timeout"])
        with sock:
            with _unverified_context().wrap_socket(sock, server_hostname=target) as ssock:
                return ssock.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None


def describe_certificate(target, der, cert):
    """Key and name facts from the DER certificate: ``(key, mismatch)``."""
    parsed = certparse.parse(der) if der else None
    if not parsed:
        return None, None
    key = {"type": parsed["key_type"], "bits": parsed["key_bits"]}
    cn = (cert or {}).get("subject_cn")
    mismatch = None
    if not certparse.matches_host(target, parsed, cn):
        names = parsed["dns_names"] + parsed["ip_names"]
        mismatch = "certificate names %s, not %s" % (
            ", ".join(names[:10]) if names else (cn or "no name"), target)
    return key, mismatch


def handshake(target, opts, connect=netutil.connect_any):
    """Connect, shake hands and return ``(observation, raw)``."""
    if opts["verify_cert"]:
        context = ssl.create_default_context()
    else:
        context = _unverified_context()
    sock, used = connect(target, opts["port"], opts["timeout"])  # OSError -> failed run
    observation = {"protocol": None, "cipher": None, "cert": None,
                   "verify_error": None, "protocol_error": None}
    raw = {
        "host": target, "port": opts["port"], "valid": False, "expired": None,
        "days_remaining": None, "expires": None, "subject_cn": None,
        "issuer": None, "protocol": None, "cipher": None, "type": "TLSScan",
        "address": used.describe(),
    }
    der = None
    try:
        with sock:
            with context.wrap_socket(sock, server_hostname=target) as ssock:
                cert = parse_certificate(ssock.getpeercert() or {})
                der = ssock.getpeercert(binary_form=True)
                cipher_info = ssock.cipher()
                observation.update({
                    "protocol": ssock.version(),
                    "cipher": cipher_info[0] if cipher_info else None,
                    "cert": cert,
                })
    except ssl.SSLCertVerificationError as exc:
        observation["verify_error"] = getattr(exc, "verify_message", None) or str(exc)
        raw["error"] = observation["verify_error"]
        der = _fetch_der(target, opts, connect)  # the names and key still matter
    except ssl.SSLError as exc:
        reason = getattr(exc, "reason", None) or ""
        if reason not in PROTOCOL_TOO_OLD_REASONS:
            raise
        observation["protocol_error"] = reason
        raw["error"] = reason
    if observation["cert"]:
        raw.update(observation["cert"])
        raw["valid"] = True
    key, mismatch = describe_certificate(target, der, observation["cert"])
    if key:
        observation["key"] = key
        raw["key_type"], raw["key_bits"] = key["type"], key["bits"]
    if mismatch:
        observation["hostname_mismatch"] = mismatch
    raw["protocol"] = observation["protocol"]
    raw["cipher"] = observation["cipher"]
    return observation, raw


def probe(target, opts, version, ciphers, connect=netutil.connect_any):
    """One handshake restricted to ``version`` and ``ciphers``; the negotiated
    cipher name, or ``None`` when the server refuses. Raises
    :class:`ProbeUnavailable` when this client cannot make the attempt."""
    context = _unverified_context()
    try:
        context.minimum_version = version
        context.maximum_version = version
        if version != ssl.TLSVersion.TLSv1_3:
            context.set_ciphers(ciphers)
    except (ValueError, ssl.SSLError) as exc:
        raise ProbeUnavailable(str(exc))
    try:
        sock, _used = connect(target, opts["port"], opts["timeout"])
    except OSError as exc:
        raise ProbeUnavailable(str(exc))
    try:
        with sock:
            with context.wrap_socket(sock, server_hostname=target) as ssock:
                info = ssock.cipher()
                return info[0] if info else None
    except ssl.SSLError as exc:
        reason = (getattr(exc, "reason", None) or "").upper()
        if "NO_PROTOCOLS_AVAILABLE" in reason:
            raise ProbeUnavailable(reason)
        return None  # handshake failure, protocol version alert, no shared cipher
    except (ConnectionError, socket.timeout, TimeoutError, EOFError):
        return None


def enumerate_ciphers(target, opts, probe_=probe, connect=netutil.connect_any):
    """``(supported, truncated)``: ``{protocol: [cipher, ...]}`` for every
    version this client could test (an empty list means not offered).

    Up to TLS 1.2 a suite is removed from the offer each time the server
    picks it, so a server with N suites costs N+1 handshakes; ``max_probes``
    bounds the total across versions.
    """
    budget = max(1, int(opts.get("max_probes", 100)))
    supported = {}
    truncated = False
    for name, version in reversed(PROBE_VERSIONS):  # newest first: the budget never starves TLS 1.3
        accepted = []
        offer = LEGACY_CIPHERS
        try:
            while True:
                if budget <= 0:
                    truncated = True
                    break
                budget -= 1
                cipher = probe_(target, opts, version, offer, connect)
                if not cipher:
                    break
                accepted.append(cipher)
                if version == ssl.TLSVersion.TLSv1_3:
                    break
                offer += ":!" + cipher
        except ProbeUnavailable:
            continue
        supported[name] = accepted
        if truncated:
            break
    return supported, truncated


def scan(run, opts=None, connect=netutil.connect_any, probe_=probe):
    opts = opts or settings()
    observation, raw = handshake(run.target, opts, connect)
    if opts.get("enumerate", True) and not observation["protocol_error"]:
        supported, truncated = enumerate_ciphers(run.target, opts, probe_, connect)
        if supported:
            observation["supported"] = supported
            raw["supported"] = supported
            if truncated:
                raw["probes_truncated"] = True
    endpoint = run.endpoint(port=opts["port"], scheme="https")
    for check_id, evidence in classify(observation):
        run.finding(check_id, endpoint, evidence=evidence, raw=raw)


if __name__ == "__main__":
    samma_finding.main(SCANNER, scan)
