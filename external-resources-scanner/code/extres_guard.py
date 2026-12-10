"""Address guard and blocklist for external-resources-scanner.

``check_host`` is the SSRF guard: the crawler calls it for the target and for
every host the browser is about to contact, and refuses any name that
resolves to a private, loopback, link-local, multicast, reserved or
otherwise non-global address. ``Blocklist`` is the offline list of known-bad
hosts; no domain of a customer ever leaves the pod.
"""

import glob
import ipaddress
import os
import socket


class BlockedAddress(Exception):
    """A host resolves to an address the scanner must not contact."""


def is_public_ip(value):
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    if ip.version == 6 and ip.sixtofour is not None:
        ip = ip.sixtofour
    return ip.is_global and not ip.is_multicast


class HostGuard(object):
    """Caches the verdict per host so a page that loads a hundred resources
    from one CDN resolves it once."""

    def __init__(self, resolver=socket.getaddrinfo, allow_private=False):
        self.resolver = resolver
        self.allow_private = allow_private
        self._verdicts = {}

    def check(self, host):
        """Return the addresses of ``host``; raise ``BlockedAddress`` when any
        of them is not public (one private answer is enough: a name that
        mixes public and private records is the classic rebinding setup)."""
        host = (host or "").strip("[]").lower().rstrip(".")
        if not host:
            raise BlockedAddress("empty host")
        if host in self._verdicts:
            verdict = self._verdicts[host]
            if isinstance(verdict, BlockedAddress):
                raise verdict
            return verdict
        try:
            addresses = self._addresses(host)
            if not addresses:
                raise BlockedAddress("%s does not resolve" % host)
            if not self.allow_private:
                bad = [a for a in addresses if not is_public_ip(a)]
                if bad:
                    raise BlockedAddress("%s resolves to a non-public address" % host)
        except BlockedAddress as exc:
            self._verdicts[host] = exc
            raise
        self._verdicts[host] = addresses
        return addresses

    def _addresses(self, host):
        try:
            return [str(ipaddress.ip_address(host))]
        except ValueError:
            pass
        try:
            infos = self.resolver(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except OSError:
            return []
        return sorted({info[4][0] for info in infos})

    def allowed(self, host):
        try:
            self.check(host)
            return True
        except BlockedAddress:
            return False


def _entries(lines):
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        # hosts-file format: "0.0.0.0 bad.example" (URLhaus host list)
        host = parts[-1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1", "::1", "::") else parts[0]
        host = host.strip().lower().rstrip(".")
        if host.startswith("*."):
            host = host[2:]
        if host and "/" not in host and "." in host:
            yield host


class Blocklist(object):
    """Hosts and the domains below them. A list is a text file: one domain per
    line, or hosts-file lines; ``#`` starts a comment. That covers the URLhaus
    host list and the Phishing.Database domain lists as well as the curated
    file shipped in the image."""

    def __init__(self):
        self.entries = {}
        self.lists = {}

    def add_lines(self, name, lines):
        count = 0
        for host in _entries(lines):
            self.entries.setdefault(host, name)
            count += 1
        self.lists[name] = self.lists.get(name, 0) + count
        return count

    def add_file(self, path):
        with open(path, encoding="utf-8", errors="replace") as handle:
            return self.add_lines(os.path.basename(path), handle.read().splitlines())

    @classmethod
    def load(cls, curated_path=None, extra_dir=None):
        blocklist = cls()
        if curated_path and os.path.isfile(curated_path):
            blocklist.add_file(curated_path)
        if extra_dir and os.path.isdir(extra_dir):
            for path in sorted(glob.glob(os.path.join(extra_dir, "*"))):
                if os.path.isfile(path):
                    blocklist.add_file(path)
        return blocklist

    def match(self, host):
        """``{"list": name, "entry": domain}`` when ``host`` or a parent
        domain is listed, else ``None``."""
        labels = (host or "").strip("[]").lower().rstrip(".").split(".")
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if candidate in self.entries:
                return {"list": self.entries[candidate], "entry": candidate}
        return None
