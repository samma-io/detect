"""retire.js pass for external-resources-scanner, in Python.

Reads the retire.js vulnerability repository (jsrepository-v4.json,
Apache-2.0, https://github.com/RetireJS/retire.js; the image carries a copy
pinned by commit and sha256) and identifies the libraries in a script the same
way retire.js does: ``uri`` and ``filename`` patterns on the URL, ``filecontent``
(and ``filecontentreplace``) patterns on the body, and ``hashes`` (sha1 of the
body). The ``func`` and ``ast`` extractors need a JavaScript engine and are not
used, so a library only they can identify is not found. A detected version is
compared with the repository's ``atOrAbove`` / ``below`` ranges.

Pure and stdlib-only: bodies come in as bytes and nothing is stored.
"""

import hashlib
import json
import os
import re
import urllib.parse

VERSION_PLACEHOLDER = "§§version§§"
VERSION_PATTERN = "([0-9][0-9a-z._\\-]+)"
SEVERITIES = ("critical", "high", "medium", "low")
MAX_BODY_BYTES = 2 * 1024 * 1024
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _tokens(version):
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", version.lower())]


def compare_versions(a, b):
    """-1, 0 or 1. A pre-release tag (``1.9.0b1``) sorts before the release."""
    ta, tb = _tokens(a), _tokens(b)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x is None:
            x = 0 if isinstance(y, int) else None
        if y is None:
            y = 0 if isinstance(x, int) else None
        if x is None and y is None:
            continue
        if x is None:      # a is the release, b has a pre-release tag
            return 1
        if y is None:
            return -1
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return -1 if x < y else 1
        elif isinstance(x, int):   # b is a tag, so b is the pre-release
            return 1
        elif isinstance(y, int):
            return -1
        elif x != y:
            return -1 if x < y else 1
    return 0


def clean_version(version):
    """The greedy version pattern also takes ``.min`` from ``jquery-1.8.3.min.js``."""
    version = re.sub(r"[._-]min$", "", version)
    return version.rstrip("._-")


def in_range(version, vulnerability):
    low, high = vulnerability.get("atOrAbove"), vulnerability.get("below")
    if low and compare_versions(version, low) < 0:
        return False
    if high and compare_versions(version, high) >= 0:
        return False
    return bool(low or high)


def _compile(pattern):
    try:
        return re.compile(pattern.replace(VERSION_PLACEHOLDER, VERSION_PATTERN))
    except re.error:
        return None  # a pattern Python's re cannot read is skipped, not fatal


class Repository(object):
    def __init__(self, data):
        self.components = {}
        for name, entry in data.items():
            extractors = entry.get("extractors") or {}
            compiled = {kind: [c for c in (_compile(p) for p in extractors.get(kind, ())) if c]
                        for kind in ("uri", "filename", "filecontent")}
            replace = []
            for item in extractors.get("filecontentreplace", ()):
                body, _, _ = item.rstrip("/").rpartition("/")
                group = re.search(r"\$(\d)$", item.rstrip("/"))
                regex = _compile(body[1:] if body.startswith("/") else body)  # sed style /regex/$n/
                if regex and group:
                    replace.append((regex, int(group.group(1))))
            self.components[name] = {
                "extractors": compiled, "replace": replace,
                "hashes": dict(extractors.get("hashes") or {}),
                "vulnerabilities": entry.get("vulnerabilities") or [],
            }

    @classmethod
    def load(cls, path=None):
        candidates = [path, os.environ.get("RETIRE_REPOSITORY"),
                      os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "jsrepository.json"),
                      "/data/jsrepository.json"]
        for candidate in candidates:
            if candidate and os.path.isfile(candidate):
                with open(candidate, encoding="utf-8") as handle:
                    return cls(json.load(handle))
        return None

    def identify(self, url, body=None):
        """``[(component, version)]`` for a script, each pair once. ``url`` may
        carry a query string (``?ver=1.8.3``); it is used here and never kept."""
        found = []
        path = urllib.parse.urlsplit(url).path
        filename = path.rsplit("/", 1)[-1]
        text = None
        digest = None
        if body is not None:
            body = body[:MAX_BODY_BYTES]
            text = body.decode("utf-8", errors="replace")
            digest = hashlib.sha1(body).hexdigest()
        for name, comp in self.components.items():
            versions = []
            for regex in comp["extractors"]["uri"]:
                m = regex.search(url)
                if m:
                    versions.append(m.group(1))
            for regex in comp["extractors"]["filename"]:
                m = regex.search(filename)
                if m:
                    versions.append(m.group(1))
            if text is not None:
                if digest in comp["hashes"]:
                    versions.append(comp["hashes"][digest])
                for regex in comp["extractors"]["filecontent"]:
                    m = regex.search(text)
                    if m:
                        versions.append(m.group(1))
                for regex, group in comp["replace"]:
                    m = regex.search(text)
                    if m and group <= (m.re.groups or 0):
                        versions.append(m.group(group))
            for version in (clean_version(v) for v in versions):
                if (name, version) not in found:
                    found.append((name, version))
                    break
        return found

    def vulnerabilities(self, component, version):
        """The repository entries whose range contains ``version``."""
        out = []
        for vuln in self.components.get(component, {}).get("vulnerabilities", ()):
            if in_range(version, vuln):
                ident = vuln.get("identifiers") or {}
                out.append({
                    "severity": vuln.get("severity", "medium") if vuln.get("severity") in SEVERITIES else "medium",
                    "summary": str(ident.get("summary", ""))[:200],
                    "cve": [c for c in ident.get("CVE", []) if CVE_RE.match(c)],
                    "ghsa": ident.get("githubID"),
                    "below": vuln.get("below"), "at_or_above": vuln.get("atOrAbove"),
                    "info": [i for i in vuln.get("info", [])][:5],
                })
        return out

    def analyze(self, url, body):
        """The script hook the crawler calls: detections with their vulnerabilities."""
        detections = []
        for component, version in self.identify(url, body):
            detections.append({"component": component, "version": version,
                               "vulnerabilities": self.vulnerabilities(component, version)})
        return detections


def aggregate(scripts, max_per_severity=25):
    """Group vulnerable detections per script origin and severity.

    ``scripts``: ``{stripped_url: {"detections": [...]}}``. Returns
    ``{severity: [{origin fields, libraries, cves, urls}]}`` plus the number of
    origins dropped; one finding per origin and severity keeps findings with
    the same check id and endpoint from colliding in the ScanReport.
    """
    import extres_analysis as analysis
    groups = {}
    for url, item in scripts.items():
        origin = analysis.split_origin(url)
        if origin is None:
            continue
        for det in item.get("detections", ()):
            worst = {}
            for vuln in det["vulnerabilities"]:
                worst.setdefault(vuln["severity"], []).append(vuln)
            for severity, vulns in worst.items():
                key = (severity, origin)
                group = groups.setdefault(key, {"origin": origin, "libraries": {}, "urls": set()})
                lib = group["libraries"].setdefault((det["component"], det["version"]), {"vulnerabilities": {}})
                for vuln in vulns:
                    lib["vulnerabilities"][(vuln["summary"], tuple(vuln["cve"]), vuln.get("ghsa"))] = vuln
                group["urls"].add(url)
    out = {s: [] for s in SEVERITIES}
    for (severity, origin), group in groups.items():
        group["severity"] = severity
        out[severity].append(group)
    dropped = {}
    for severity in SEVERITIES:
        out[severity].sort(key=lambda g: (-len(g["libraries"]), g["origin"]))
        if len(out[severity]) > max_per_severity:
            dropped[severity] = len(out[severity]) - max_per_severity
            out[severity] = out[severity][:max_per_severity]
    return out, dropped
