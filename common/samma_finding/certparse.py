"""A minimal DER reader for the three things the stdlib does not expose from a
certificate: the public key type and size, and the subject alternative names.

Only the parts of X.509 that are needed are walked; anything unexpected
returns ``None`` rather than raising, so an odd certificate never fails a run.
"""

import ipaddress

OID_RSA = "1.2.840.113549.1.1.1"
OID_EC = "1.2.840.10045.2.1"
OID_ED25519 = "1.3.101.112"
OID_ED448 = "1.3.101.113"
OID_SAN = "2.5.29.17"
EC_CURVE_BITS = {
    "1.2.840.10045.3.1.1": 192,   # prime192v1
    "1.3.132.0.33": 224,          # secp224r1
    "1.2.840.10045.3.1.7": 256,   # prime256v1
    "1.3.132.0.34": 384,          # secp384r1
    "1.3.132.0.35": 521,          # secp521r1
}


class DerError(ValueError):
    pass


def _tlv(data, pos):
    """``(tag, content_start, content_end)`` of the element at ``pos``."""
    if pos + 2 > len(data):
        raise DerError("truncated")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise DerError("bad length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise DerError("truncated")
    return tag, pos, end


def _children(data, start, end):
    pos = start
    while pos < end:
        tag, cstart, cend = _tlv(data, pos)
        yield tag, cstart, cend
        pos = cend


def _oid(data, start, end):
    raw = data[start:end]
    if not raw:
        raise DerError("empty oid")
    parts = [raw[0] // 40, raw[0] % 40]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _public_key(data, start, end):
    items = list(_children(data, start, end))
    if len(items) < 2 or items[1][0] != 0x03:
        raise DerError("no key")
    alg = list(_children(data, items[0][1], items[0][2]))
    algorithm = _oid(data, alg[0][1], alg[0][2])
    bit_start = items[1][1] + 1  # skip the unused-bits byte
    bit_end = items[1][2]
    if algorithm == OID_RSA:
        _t, s, e = _tlv(data, bit_start)
        modulus = next(_children(data, s, e))
        number = int.from_bytes(data[modulus[1]:modulus[2]], "big")
        return {"type": "RSA", "bits": number.bit_length()}
    if algorithm == OID_EC:
        curve = _oid(data, alg[1][1], alg[1][2]) if len(alg) > 1 and alg[1][0] == 0x06 else None
        bits = EC_CURVE_BITS.get(curve)
        if bits is None and bit_end > bit_start and data[bit_start] == 0x04:
            bits = (bit_end - bit_start - 1) // 2 * 8
        return {"type": "EC", "bits": bits}
    if algorithm == OID_ED25519:
        return {"type": "Ed25519", "bits": 256}
    if algorithm == OID_ED448:
        return {"type": "Ed448", "bits": 456}
    return {"type": algorithm, "bits": None}


def _names(data, start, end):
    dns, ips = [], []
    for _tag, estart, eend in _children(data, start, end):  # each Extension
        parts = list(_children(data, estart, eend))
        if not parts or parts[0][0] != 0x06 or _oid(data, parts[0][1], parts[0][2]) != OID_SAN:
            continue
        octets = parts[-1]
        if octets[0] != 0x04:
            continue
        _t, s, e = _tlv(data, octets[1])
        for tag, nstart, nend in _children(data, s, e):
            value = data[nstart:nend]
            if tag == 0x82:
                dns.append(value.decode("ascii", "replace").lower())
            elif tag == 0x87 and len(value) in (4, 16):
                ips.append(str(ipaddress.ip_address(bytes(value))))
    return dns, ips


def parse(der):
    """``{"key_type", "key_bits", "dns_names", "ip_names"}`` or ``None``."""
    try:
        _t, start, end = _tlv(der, 0)
        _t, tstart, tend = _tlv(der, start)  # tbsCertificate
        fields = list(_children(der, tstart, tend))
        index = 1 if fields and fields[0][0] == 0xA0 else 0
        # serial, signature, issuer, validity, subject, spki
        spki = fields[index + 5]
        key = _public_key(der, spki[1], spki[2])
        dns, ips = [], []
        for tag, s, e in fields[index + 6:]:
            if tag == 0xA3:
                _t, xs, xe = _tlv(der, s)
                dns, ips = _names(der, xs, xe)
        return {"key_type": key["type"], "key_bits": key["bits"],
                "dns_names": dns, "ip_names": ips}
    except (DerError, IndexError, ValueError):
        return None


def _label_match(pattern, host):
    p_labels = pattern.split(".")
    h_labels = host.split(".")
    if len(p_labels) != len(h_labels) or len(p_labels) < 3 and p_labels[0] == "*":
        return False
    if p_labels[1:] != h_labels[1:]:
        return False
    first = p_labels[0]
    return first == "*" or first == h_labels[0]


def matches_host(host, parsed, common_name=None):
    """Whether the certificate names ``host``: SAN entries, or the CN only
    when there is no SAN at all (RFC 6125). A wildcard covers one label."""
    host = host.strip().rstrip(".").lower()
    try:
        address = str(ipaddress.ip_address(host))
    except ValueError:
        address = None
    if address is not None:
        return address in parsed["ip_names"]
    names = parsed["dns_names"]
    if not names and not parsed["ip_names"] and common_name:
        names = [common_name.lower()]
    return any(_label_match(name.rstrip("."), host) for name in names)
