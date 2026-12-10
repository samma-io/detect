"""Pure analysis for external-resources-scanner: URLs, origins, the public
suffix list, mixed content and the per-origin aggregation.

Nothing here touches the network or a browser, so the unit tests drive it
directly. URLs are always stored with the userinfo, query and fragment
removed: a query string can carry a token and nothing in the findings needs
it.
"""

import ipaddress
import os
import sys
import urllib.parse

RESOURCE_TYPES = ("script", "style", "font", "image", "media", "iframe", "xhr", "other")
# Mixed Content level 2: images, audio and video are optionally blockable
# (passive); everything else a page loads over http is blockable (active).
PASSIVE_TYPES = ("image", "media")
SRI_TYPES = ("script", "style")

DEFAULT_PORTS = {"http": 80, "https": 443}

# Used only when no public suffix list file is available (a development
# checkout). The image always carries the real list.
FALLBACK_SUFFIXES = (
    "co.uk org.uk ac.uk gov.uk me.uk com.au net.au org.au edu.au co.nz co.jp ne.jp or.jp "
    "com.br com.cn com.mx co.in co.za com.tr com.tw com.hk com.sg github.io gitlab.io "
    "herokuapp.com appspot.com cloudfront.net amazonaws.com azurewebsites.net netlify.app "
    "pages.dev vercel.app"
).split()


# -- URLs and origins -----------------------------------------------------------

def strip_url(url):
    """``url`` without userinfo, query and fragment; ``""`` when it has no host."""
    try:
        parts = urllib.parse.urlsplit(url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return ""
    if not parts.scheme or not host:
        return ""
    netloc = host if ":" not in host else "[%s]" % host
    if port and port != DEFAULT_PORTS.get(parts.scheme.lower()):
        netloc += ":%d" % port
    return urllib.parse.urlunsplit((parts.scheme.lower(), netloc.lower(), parts.path or "/", "", ""))


def split_origin(url):
    """``(scheme, host, port)`` of an http(s) URL with the default port filled
    in, or ``None`` for anything else."""
    try:
        parts = urllib.parse.urlsplit(url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in DEFAULT_PORTS or not host:
        return None
    return scheme, host.lower().rstrip("."), port or DEFAULT_PORTS[scheme]


def origin_string(scheme, host, port):
    netloc = host if ":" not in host else "[%s]" % host
    if port != DEFAULT_PORTS.get(scheme):
        netloc += ":%d" % port
    return "%s://%s" % (scheme, netloc)


def is_ip_literal(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


# -- public suffix list ---------------------------------------------------------

class PublicSuffixList(object):
    """The publicsuffix.org algorithm: exact, wildcard and exception rules,
    ICANN and private sections alike (so ``a.github.io`` and ``b.github.io``
    are different registrable domains)."""

    def __init__(self, lines):
        self.exact, self.wild, self.exceptions = set(), set(), set()
        for line in lines:
            rule = line.strip().split()[0].lower() if line.strip() and not line.startswith("//") else ""
            if not rule:
                continue
            if rule.startswith("!"):
                self.exceptions.add(rule[1:])
            elif rule.startswith("*."):
                self.wild.add(rule[2:])
            else:
                self.exact.add(rule)

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as handle:
            return cls(handle.read().splitlines())

    @classmethod
    def fallback(cls):
        return cls(FALLBACK_SUFFIXES)

    def suffix_length(self, labels):
        """How many trailing labels of ``labels`` are the public suffix."""
        for i in range(len(labels)):
            candidate = ".".join(labels[i:])
            if candidate in self.exceptions:
                return len(labels) - i - 1
            if candidate in self.exact:
                return len(labels) - i
            if i + 1 < len(labels) and ".".join(labels[i + 1:]) in self.wild:
                return len(labels) - i
        return 1

    def registrable_domain(self, host):
        host = (host or "").strip("[]").lower().rstrip(".")
        if not host or is_ip_literal(host):
            return host
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
        labels = host.split(".")
        keep = self.suffix_length(labels) + 1
        if keep > len(labels):
            return host
        return ".".join(labels[-keep:])


def load_psl(path=None):
    """The list at ``path`` (or ``PSL_FILE``, or next to the code); the small
    built-in fallback, with a warning, when there is none."""
    candidates = [path, os.environ.get("PSL_FILE"),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "public_suffix_list.dat"),
                  "/data/public_suffix_list.dat"]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return PublicSuffixList.from_file(candidate)
    sys.stderr.write("WARNING: no public suffix list found; using a small built-in one\n")
    return PublicSuffixList.fallback()


# -- one resource ---------------------------------------------------------------

def mixed_kind(page_scheme, resource_scheme, rtype):
    """``"active"``, ``"passive"`` or ``None`` for one resource of an https page."""
    if page_scheme != "https" or resource_scheme != "http":
        return None
    return "passive" if rtype in PASSIVE_TYPES else "active"


def describe_resource(page_url, url, rtype, target_registrable, psl, status=None, size=None,
                      initiator=None, sri=None, crossorigin=None, observed=("network",)):
    """The record kept per resource and page, or ``None`` for a URL that is
    not an http(s) one (data:, blob:, about:)."""
    origin = split_origin(url)
    if origin is None:
        return None
    scheme, host, port = origin
    page_origin = split_origin(page_url)
    registrable = psl.registrable_domain(host)
    return {
        "page": strip_url(page_url),
        "url": strip_url(url),
        "type": rtype if rtype in RESOURCE_TYPES else "other",
        "origin": origin_string(scheme, host, port),
        "host": host,
        "port": port,
        "registrable": registrable,
        "third_party": registrable != target_registrable,
        "scheme": scheme,
        "mixed": mixed_kind(page_origin[0] if page_origin else None, scheme, rtype),
        "sri": sri,
        "crossorigin": crossorigin,
        "initiator": strip_url(initiator) if initiator else None,
        "status": status,
        "size": size,
        "observed": list(observed),
    }


def merge_resources(network, dom, page_url, target_registrable, psl):
    """One list of resource records for a page from what the network saw and
    what the DOM asked for.

    ``network`` items: ``{url, type, status, size, initiator}``. ``dom`` items:
    ``{url, type, integrity (bool), crossorigin}``. A DOM reference is the only
    source of SRI and the only evidence of a resource the browser refused to
    load (blocked mixed content), so it is kept even without a request. SRI is
    ``None`` ("unknown") for a resource seen on the network only.
    """
    merged = {}
    for item in network:
        record = describe_resource(page_url, item["url"], item["type"], target_registrable, psl,
                                   status=item.get("status"), size=item.get("size"),
                                   initiator=item.get("initiator"))
        if record:
            merged.setdefault((record["type"], record["url"]), record)
    for item in dom:
        rtype = item["type"]
        sri = bool(item.get("integrity")) if rtype in SRI_TYPES else None
        record = describe_resource(page_url, item["url"], rtype, target_registrable, psl,
                                   sri=sri, crossorigin=item.get("crossorigin") or None,
                                   observed=("dom",))
        if not record:
            continue
        key = (record["type"], record["url"])
        if key in merged:
            merged[key]["sri"] = sri
            merged[key]["crossorigin"] = record["crossorigin"]
            merged[key]["observed"] = ["network", "dom"]
        else:
            merged[key] = record
    return sorted(merged.values(), key=lambda r: (r["type"], r["url"]))


# -- aggregation ----------------------------------------------------------------

def _path(url):
    return urllib.parse.urlsplit(url).path or "/"


def _cap_sorted(values, limit):
    values = sorted(values)
    return values[:limit], max(0, len(values) - limit)


class OriginStats(object):
    def __init__(self, resource):
        self.origin = resource["origin"]
        self.host = resource["host"]
        self.port = resource["port"]
        self.scheme = resource["scheme"]
        self.registrable = resource["registrable"]
        self.third_party = resource["third_party"]
        self.types = {}
        self.pages = set()
        self.urls = set()
        self.by_type_urls = {}
        self.mixed_active = set()
        self.mixed_passive = set()
        self.sri_missing = set()
        self.blocklisted = None

    def add(self, resource):
        self.types[resource["type"]] = self.types.get(resource["type"], 0) + 1
        self.pages.add(resource["page"])
        self.urls.add(resource["url"])
        self.by_type_urls.setdefault(resource["type"], set()).add(resource["url"])
        if resource["mixed"] == "active":
            self.mixed_active.add(resource["url"])
        elif resource["mixed"] == "passive":
            self.mixed_passive.add(resource["url"])
        if resource["third_party"] and resource["type"] in SRI_TYPES and resource["sri"] is False:
            self.sri_missing.add(resource["url"])

    def summary(self):
        return {"origin": self.origin, "registrable": self.registrable, "third_party": self.third_party,
                "types": dict(sorted(self.types.items())), "pages": len(self.pages),
                "resources": len(self.urls)}


def origin_stats(pages, blocklist=None):
    """``{origin: OriginStats}`` over every resource of every page."""
    stats = {}
    for page in pages:
        for resource in page.get("resources", ()):
            entry = stats.get(resource["origin"])
            if entry is None:
                entry = stats[resource["origin"]] = OriginStats(resource)
            entry.add(resource)
    if blocklist is not None:
        for entry in stats.values():
            entry.blocklisted = blocklist.match(entry.host)
    return stats


def _pages_text(entry):
    pages = sorted(entry.pages)
    first = ", ".join(_path(p) for p in pages[:3])
    more = len(pages) - 3
    return "%d page%s (%s%s)" % (len(pages), "" if len(pages) == 1 else "s", first,
                                 ", +%d more" % more if more > 0 else "")


def _types_text(entry, urls=None):
    counts = {}
    for rtype, found in entry.by_type_urls.items():
        n = len(found if urls is None else found & urls)
        if n:
            counts[rtype] = n
    return ", ".join("%d %s" % (n, t) for t, n in sorted(counts.items()))


def _origin_raw(entry, urls, limit):
    shown, hidden = _cap_sorted(urls, limit)
    return {"origin": entry.origin, "registrable": entry.registrable, "urls": shown,
            "urls_not_shown": hidden, "pages": sorted(entry.pages)[:limit],
            "page_count": len(entry.pages), "types": dict(sorted(entry.types.items()))}


def summarize(pages, crawl_info=None, blocklist=None, max_per_check=25, raw_urls=20):
    """The findings of one crawl, aggregated per origin and per check.

    Returns ``{"findings": [{check_id, host, port, scheme, evidence, raw}],
    "dropped": {check_id: n}}``. At most ``max_per_check`` origins per check
    (worst first), so one scan stays well under the 200-finding ScanReport
    cap; ``dropped`` counts the origins that did not fit and the inventory
    carries the complete origin list.
    """
    crawl_info = crawl_info or {}
    stats = origin_stats(pages, blocklist)
    ordered = sorted(stats.values(), key=lambda e: (-len(e.urls), e.origin))
    findings, dropped = [], {}

    def emit(check_id, entries, evidence_for, raw_for):
        entries = list(entries)
        for entry in entries[:max_per_check]:
            findings.append({"check_id": check_id, "host": entry.host, "port": entry.port,
                             "scheme": entry.scheme, "evidence": evidence_for(entry),
                             "raw": raw_for(entry)})
        if len(entries) > max_per_check:
            dropped[check_id] = len(entries) - max_per_check

    emit("SAMMA-EXTRES-BLOCKLISTED", [e for e in ordered if e.blocklisted],
         lambda e: "%s is on the %s blocklist (entry %s); loaded on %s: %s" % (
             e.host, e.blocklisted["list"], e.blocklisted["entry"], _pages_text(e), _types_text(e)),
         lambda e: dict(_origin_raw(e, e.urls, raw_urls), blocklist=e.blocklisted))

    emit("SAMMA-EXTRES-MIXED-ACTIVE", [e for e in ordered if e.mixed_active],
         lambda e: "%s loaded over plain http from an https page on %s: %s" % (
             e.origin, _pages_text(e), _types_text(e, e.mixed_active)),
         lambda e: _origin_raw(e, e.mixed_active, raw_urls))

    emit("SAMMA-EXTRES-MIXED-PASSIVE", [e for e in ordered if e.mixed_passive],
         lambda e: "%s loaded over plain http from an https page on %s: %s" % (
             e.origin, _pages_text(e), _types_text(e, e.mixed_passive)),
         lambda e: _origin_raw(e, e.mixed_passive, raw_urls))

    emit("SAMMA-EXTRES-SRI-MISSING", [e for e in ordered if e.sri_missing],
         lambda e: "%d third-party script/style resource%s from %s without a Subresource Integrity "
                   "hash, on %s" % (len(e.sri_missing), "" if len(e.sri_missing) == 1 else "s",
                                    e.origin, _pages_text(e)),
         lambda e: _origin_raw(e, e.sri_missing, raw_urls))

    emit("SAMMA-EXTRES-THIRD-PARTY-SCRIPT",
         [e for e in ordered if e.third_party and e.types.get("script")],
         lambda e: "third-party script from %s (%s): %d script%s on %s" % (
             e.origin, e.registrable, len(e.by_type_urls["script"]),
             "" if len(e.by_type_urls["script"]) == 1 else "s", _pages_text(e)),
         lambda e: _origin_raw(e, e.by_type_urls["script"], raw_urls))

    emit("SAMMA-EXTRES-THIRD-PARTY-IFRAME",
         [e for e in ordered if e.third_party and e.types.get("iframe")],
         lambda e: "third-party frame from %s (%s): %d frame%s on %s" % (
             e.origin, e.registrable, len(e.by_type_urls["iframe"]),
             "" if len(e.by_type_urls["iframe"]) == 1 else "s", _pages_text(e)),
         lambda e: _origin_raw(e, e.by_type_urls["iframe"], raw_urls))

    return {"findings": findings, "dropped": dropped, "stats": stats}


def inventory(pages, stats, crawl_info, dropped, max_origins=100, max_pages=100):
    """``(evidence, raw)`` of the one INVENTORY finding: every page and every
    origin, as counts and stripped URLs; no bodies, headers or cookies."""
    third = [e for e in stats.values() if e.third_party]
    third_domains = sorted({e.registrable for e in third})
    total = sum(len(p.get("resources", ())) for p in pages)
    summaries = [e.summary() for e in sorted(stats.values(), key=lambda e: (not e.third_party, -len(e.urls), e.origin))]
    page_list = [{"url": p["url"], "status": p.get("status"), "depth": p.get("depth"),
                  "resources": len(p.get("resources", ())),
                  "third_party_resources": sum(1 for r in p.get("resources", ()) if r["third_party"]),
                  "error": p.get("error")} for p in pages]
    shown_domains = ", ".join(third_domains[:8]) + (", +%d more" % (len(third_domains) - 8) if len(third_domains) > 8 else "")
    evidence = "%d page%s crawled, %d resource reference%s, %d origin%s (%d third-party: %s)" % (
        len(pages), "" if len(pages) == 1 else "s", total, "" if total == 1 else "s",
        len(stats), "" if len(stats) == 1 else "s", len(third_domains), shown_domains or "none")
    if crawl_info.get("truncated"):
        evidence += "; crawl stopped early: %s" % ", ".join(crawl_info["truncated"])
    raw = {"type": "ExternalResourcesInventory",
           "pages": page_list[:max_pages], "pages_not_shown": max(0, len(page_list) - max_pages),
           "origins": summaries[:max_origins], "origins_not_shown": max(0, len(summaries) - max_origins),
           "third_party_domains": third_domains[:max_origins],
           "totals": {"pages": len(pages), "resources": total, "origins": len(stats),
                      "third_party_origins": len(third)},
           "crawl": crawl_info, "origins_dropped_from_findings": dropped}
    return evidence, raw
