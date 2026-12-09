"""dns-scanner: the A, AAAA, MX and TXT records of the target, plus DNS hygiene.

One inventory record per target carries every answer; a name that does not
exist is its own finding. When every query errors the run is failed.

After the inventory the scanner runs hygiene checks, all against the one
configured target name (and the direct CNAME targets of the target and its
``www`` label), within a fixed query budget:

* mail (SPF, DMARC, DKIM selectors) only when the name looks mail-enabled,
  that is it has a real MX or an SPF record, so web-only names stay quiet;
* CAA and DNSSEC, only where the name looks like a zone apex (two labels);
* dangling CNAMEs (possible subdomain takeover).

A query that errors or times out is "unknown" and never a finding; only a
definite "no such record" counts as absent. A DKIM selector that is not found
is never a finding. IP targets skip every hygiene check.
"""

import base64
import ipaddress
import os
import re

import samma_finding
from samma_finding import config
from samma_finding.run import describe_exception

SCANNER = "dns-scanner"
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "config.yaml")
DEFAULT_RECORD_TYPES = ["A", "AAAA", "MX", "TXT"]
QUERY_TIMEOUT = 5.0
MAX_HYGIENE_QUERIES = 30
SPF_LOOKUP_LIMIT = 10
WEAK_RSA_BITS = 1024
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail")
# Provider suffixes where a CNAME to a deleted resource is a known takeover
# pattern. Matched on the CNAME target, only together with NXDOMAIN.
TAKEOVER_SUFFIXES = (
    ".s3.amazonaws.com", ".s3-website-us-east-1.amazonaws.com", ".elasticbeanstalk.com",
    ".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net",
    ".blob.core.windows.net", ".azureedge.net",
    ".github.io", ".herokuapp.com", ".herokudns.com", ".netlify.app", ".vercel.app",
    ".pages.dev", ".surge.sh", ".ghost.io", ".wordpress.com", ".readme.io",
    ".zendesk.com", ".helpscoutdocs.com", ".statuspage.io", ".fastly.net",
    ".myshopify.com", ".unbouncepages.com", ".bitbucket.io", ".cargocollective.com",
)


class NameDoesNotExist(Exception):
    """The resolver answered NXDOMAIN."""


def settings(environ=None, cfg=None):
    env = os.environ if environ is None else environ
    section = config.section("dns-scanner", CONFIG_PATH, cfg)
    raw = env.get("RECORD_TYPES", "")
    if raw:
        types = [r.strip().upper() for r in raw.split(",") if r.strip()]
    else:
        types = [str(r).upper() for r in section.get("record_types", DEFAULT_RECORD_TYPES)]
    return {"record_types": types}


def query_dns(target, rtype):
    """``[value, ...]`` or ``None`` for no answer; raises ``NameDoesNotExist``."""
    import dns.resolver  # third-party: dnspython, installed in the image
    try:
        return [rdata.to_text() for rdata in
                dns.resolver.resolve(target, rtype, lifetime=QUERY_TIMEOUT)]
    except dns.resolver.NoAnswer:
        return None
    except dns.resolver.NXDOMAIN:
        raise NameDoesNotExist(target)


def collect(target, record_types, query=query_dns):
    """``(records, errors, nxdomain)`` over every record type."""
    records = []
    errors = []
    for rtype in record_types:
        try:
            values = query(target, rtype)
        except NameDoesNotExist:
            return records, errors, True
        except Exception as exc:
            errors.append({"record_type": rtype, "error": describe_exception(exc)})
            continue
        if values is None:
            records.append({"record_type": rtype, "value": None})
        else:
            for value in values:
                records.append({"record_type": rtype, "value": value})
    return records, errors, False


def summarize(records, errors):
    by_type = {}
    for r in records:
        by_type.setdefault(r["record_type"], [])
        if r["value"] is not None:
            by_type[r["record_type"]].append(r["value"])
    parts = ["%s: %s" % (rtype, ", ".join(values) if values else "none")
             for rtype, values in by_type.items()]
    parts.extend("%s: error %s" % (e["record_type"], e["error"]) for e in errors)
    return "; ".join(parts)


# -- pure parsing and classification (no resolver) -----------------------------

_TXT_CHUNK = re.compile(r'"((?:[^"\\]|\\.)*)"')


def txt_value(text):
    """The string of one TXT answer: quoted chunks joined, or the text as is."""
    chunks = _TXT_CHUNK.findall(text)
    return "".join(chunks) if chunks else text.strip()


def is_ip(target):
    try:
        ipaddress.ip_address(target.strip("[]"))
        return True
    except ValueError:
        return False


def looks_like_apex(name):
    """True for a two-label name; deeper names inherit CAA and are not zone cuts."""
    return len([label for label in name.rstrip(".").split(".") if label]) <= 2


def has_mail_mx(mx_values):
    """A real MX exists; the null MX (``0 .``) means the name accepts no mail."""
    for value in mx_values or []:
        parts = value.split()
        if parts and parts[-1] != ".":
            return True
    return False


def parse_spf(txt_values):
    """``None`` without an SPF record, else a dict describing the first one."""
    records = [v for v in txt_values or [] if v.strip().lower().startswith("v=spf1")
               and (v.strip().lower() == "v=spf1" or v.strip()[6:7].isspace())]
    if not records:
        return None
    record = records[0].strip()
    terms = record.split()[1:]
    lookups = 0
    all_qualifier = None
    for term in terms:
        low = term.lower()
        if low.startswith("redirect="):
            lookups += 1
            continue
        qualifier = low[0] if low[0] in "+-~?" else "+"
        mech = low.lstrip("+-~?")
        name = re.split(r"[:/=]", mech, 1)[0]
        if name == "all":
            all_qualifier = qualifier
        elif name in ("include", "a", "mx", "ptr", "exists"):
            lookups += 1
    return {"record": record, "count": len(records), "all": all_qualifier, "lookups": lookups}


def classify_spf(spf):
    """Check ids for a parsed SPF record, in order."""
    if spf is None:
        return ["SAMMA-DNS-SPF-MISSING"]
    out = []
    if spf["all"] in ("+", "?"):
        out.append("SAMMA-DNS-SPF-PERMISSIVE")
    if spf["lookups"] > SPF_LOOKUP_LIMIT:
        out.append("SAMMA-DNS-SPF-TOO-MANY-LOOKUPS")
    return out


def parse_tag_record(text):
    """``{tag: value}`` of a ``k=v; k=v`` record (DMARC, DKIM)."""
    tags = {}
    for part in text.split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


def parse_dmarc(txt_values):
    """``None`` without a DMARC record, else ``{"record", "policy", "valid"}``."""
    records = [v.strip() for v in txt_values or [] if v.strip().lower().startswith("v=dmarc1")]
    if not records:
        return None
    tags = parse_tag_record(records[0])
    policy = tags.get("p", "").lower()
    valid = len(records) == 1 and policy in ("none", "quarantine", "reject")
    return {"record": records[0], "policy": policy or None, "valid": valid}


def classify_dmarc(dmarc):
    if dmarc is None:
        return ["SAMMA-DNS-DMARC-MISSING"]
    if not dmarc["valid"]:
        return ["SAMMA-DNS-DMARC-INVALID"]
    if dmarc["policy"] == "none":
        return ["SAMMA-DNS-DMARC-POLICY-NONE"]
    return []


def _der(buf, pos):
    """``(tag, content_start, content_end)`` of the DER element at ``pos``."""
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4:
            raise ValueError("bad DER length")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    if pos + length > len(buf):
        raise ValueError("DER element overruns buffer")
    return tag, pos, pos + length


def rsa_modulus_bits(der):
    """Modulus size of a DER SubjectPublicKeyInfo or PKCS#1 RSAPublicKey, or ``None``."""
    try:
        tag, start, end = _der(der, 0)
        if tag != 0x30:
            return None
        tag, s1, e1 = _der(der, start)
        if tag == 0x30:                      # SubjectPublicKeyInfo: algorithm, bit string
            tag, s2, e2 = _der(der, e1)
            if tag != 0x03:
                return None
            der, start, end = der[s2 + 1:e2], 0, e2 - s2 - 1    # skip unused-bits byte
            tag, start, end = _der(der, 0)
            if tag != 0x30:
                return None
            tag, s1, e1 = _der(der, start)
        if tag != 0x02:
            return None
        modulus = int.from_bytes(der[s1:e1], "big")
        return modulus.bit_length() or None
    except (ValueError, IndexError):
        return None


def dkim_key_bits(record):
    """RSA key size in bits of a DKIM TXT record, or ``None`` when there is
    no usable RSA key (revoked, another key type, or not parseable)."""
    tags = parse_tag_record(record)
    if tags.get("k", "rsa").lower() != "rsa":
        return None
    key = "".join(tags.get("p", "").split())
    if not key:
        return None
    try:
        return rsa_modulus_bits(base64.b64decode(key + "=" * (-len(key) % 4), validate=True))
    except ValueError:
        return None


def classify_dkim(record):
    """Check ids for a DKIM record that exists."""
    out = ["SAMMA-DNS-DKIM-FOUND"]
    bits = dkim_key_bits(record)
    if bits is not None and bits < WEAK_RSA_BITS:
        out.append("SAMMA-DNS-DKIM-WEAK-KEY")
    return out


def takeover_provider(cname_target):
    """The matching provider suffix for a CNAME target, or ``None``."""
    name = "." + cname_target.rstrip(".").lower()
    for suffix in TAKEOVER_SUFFIXES:
        if name.endswith(suffix):
            return suffix.lstrip(".")
    return None


def classify_cname(cname_target, target_state):
    """Check id for a CNAME; ``target_state`` is ``resolves``, ``nxdomain`` or ``unknown``."""
    if target_state == "nxdomain":
        if takeover_provider(cname_target):
            return "SAMMA-DNS-CNAME-TAKEOVER-PRONE"
        return "SAMMA-DNS-CNAME-DANGLING"
    return "SAMMA-DNS-CNAME-RECORD"


def classify_caa(values):
    return "SAMMA-DNS-CAA-PRESENT" if values else "SAMMA-DNS-CAA-MISSING"


# -- hygiene checks (resolver behind ``query``) --------------------------------

class Probe(object):
    """A capped front for ``query``: ``(state, values)`` and never an exception.

    ``state`` is ``found``, ``absent`` (no answer or NXDOMAIN, definitive) or
    ``unknown`` (error, timeout or budget used up). Only ``absent`` may become
    a finding.
    """

    def __init__(self, query, limit=MAX_HYGIENE_QUERIES):
        self.query = query
        self.limit = limit
        self.used = 0

    def ask(self, name, rtype):
        if self.used >= self.limit:
            return "unknown", None
        self.used += 1
        try:
            values = self.query(name, rtype)
        except NameDoesNotExist:
            return "nxdomain", None
        except Exception:
            return "unknown", None
        if not values:
            return "absent", None
        return "found", list(values)


def _txt(values):
    return [txt_value(v) for v in values or []]


def mail_checks(target, records, probe):
    """``[(check_id, evidence, raw)]`` for SPF, DMARC and DKIM, or ``[]``."""
    known = {}
    for r in records:
        known.setdefault(r["record_type"], [])
        if r["value"] is not None:
            known[r["record_type"]].append(r["value"])

    def fetch(rtype):
        if rtype in known:
            return "found" if known[rtype] else "absent", known[rtype]
        return probe.ask(target, rtype)

    mx_state, mx = fetch("MX")
    txt_state, txt = fetch("TXT")
    spf = parse_spf(_txt(txt)) if txt_state == "found" else None
    mail = has_mail_mx(mx) or spf is not None
    if not mail:
        return []
    out = []
    if spf is None and txt_state in ("found", "absent") and has_mail_mx(mx):
        out.append(("SAMMA-DNS-SPF-MISSING", "MX exists but no SPF record on %s" % target,
                    {"mx": mx}))
    elif spf is not None:
        for check_id in classify_spf(spf):
            if check_id == "SAMMA-DNS-SPF-PERMISSIVE":
                note = "SPF ends in %sall: %s" % (spf["all"], spf["record"])
            else:
                note = "SPF needs %d DNS lookups (limit %d): %s" % (
                    spf["lookups"], SPF_LOOKUP_LIMIT, spf["record"])
            out.append((check_id, note, {"spf": spf["record"], "lookups": spf["lookups"]}))

    state, values = probe.ask("_dmarc." + target, "TXT")
    if state == "found":
        dmarc = parse_dmarc(_txt(values))
        if dmarc is None:
            state = "absent"
        else:
            for check_id in classify_dmarc(dmarc):
                out.append((check_id, "DMARC: %s" % dmarc["record"], {"dmarc": dmarc["record"]}))
    if state in ("absent", "nxdomain"):
        out.append(("SAMMA-DNS-DMARC-MISSING", "no DMARC record at _dmarc.%s" % target, {}))

    for selector in DKIM_SELECTORS:
        name = "%s._domainkey.%s" % (selector, target)
        state, values = probe.ask(name, "TXT")
        if state != "found":
            continue                      # not found is never a finding
        record = next((v for v in _txt(values) if "p=" in v.lower()), None)
        if record is None:
            continue
        bits = dkim_key_bits(record)
        for check_id in classify_dkim(record):
            if check_id == "SAMMA-DNS-DKIM-WEAK-KEY":
                note = "DKIM selector %s has a %d-bit RSA key" % (selector, bits)
            else:
                note = "DKIM selector %s exists (%s)" % (
                    selector, "%d-bit RSA" % bits if bits else "key size unknown")
            out.append((check_id, note, {"selector": selector, "key_bits": bits}))
    return out


def apex_checks(target, probe):
    """CAA and DNSSEC, for a name that looks like a zone apex."""
    out = []
    state, values = probe.ask(target, "CAA")
    if state == "found":
        out.append((classify_caa(values), "CAA: %s" % ", ".join(values), {"caa": values}))
    elif state == "absent" and looks_like_apex(target):
        out.append((classify_caa(None), "no CAA record on %s" % target, {}))
    if looks_like_apex(target):
        key_state, _ = probe.ask(target, "DNSKEY")
        if key_state == "absent":
            ds_state, _ = probe.ask(target, "DS")
            if ds_state == "absent":
                out.append(("SAMMA-DNS-DNSSEC-NOT-SIGNED",
                            "no DNSKEY or DS record for %s" % target, {}))
    return out


def cname_checks(target, probe):
    """Dangling-CNAME checks for the target and its ``www`` label."""
    out = []
    names = [target] if target.lower().startswith("www.") else [target, "www." + target]
    for name in names:
        state, values = probe.ask(name, "CNAME")
        if state != "found":
            continue
        cname = values[0].rstrip(".")
        t_state, _ = probe.ask(cname, "A")
        resolved = {"found": "resolves", "absent": "resolves", "nxdomain": "nxdomain"}.get(
            t_state, "unknown")
        check_id = classify_cname(cname, resolved)
        provider = takeover_provider(cname)
        if check_id == "SAMMA-DNS-CNAME-RECORD":
            note = "%s is a CNAME to %s (%s)" % (name, cname,
                                                 "resolves" if resolved == "resolves" else "not checked")
        elif provider:
            note = "possible subdomain takeover: %s is a CNAME to %s, which does not exist (%s)" % (
                name, cname, provider)
        else:
            note = "possible subdomain takeover: %s is a CNAME to %s, which does not exist" % (
                name, cname)
        out.append((check_id, note, {"name": name, "cname": cname, "target": resolved}))
    return out


def hygiene(target, records, query):
    """Every hygiene finding for a hostname target; ``[]`` for an IP."""
    if is_ip(target):
        return []
    probe = Probe(query)
    return mail_checks(target, records, probe) + apex_checks(target, probe) + cname_checks(target, probe)


def scan(run, opts=None, query=query_dns):
    opts = opts or settings()
    records, errors, nxdomain = collect(run.target, opts["record_types"], query)
    endpoint = run.endpoint(scheme="dns")
    if nxdomain:
        run.finding("SAMMA-DNS-NXDOMAIN", endpoint, evidence="NXDOMAIN for %s" % run.target,
                    raw={"host": run.target, "error": "NXDOMAIN", "type": "DNSScan"})
        return
    if errors and len(errors) == len(opts["record_types"]):
        raise LookupError("every DNS query failed: " + "; ".join(
            "%s %s" % (e["record_type"], e["error"]) for e in errors))
    raw = {"host": run.target, "records": records, "errors": errors, "type": "DNSScan"}
    run.finding("SAMMA-DNS-RECORDS", endpoint, evidence=summarize(records, errors), raw=raw)
    for check_id, evidence, extra in hygiene(run.target, records, query):
        run.finding(check_id, endpoint, evidence=evidence,
                    raw=dict(extra, host=run.target, type="DNSScan"))


if __name__ == "__main__":
    samma_finding.main(SCANNER, scan)
