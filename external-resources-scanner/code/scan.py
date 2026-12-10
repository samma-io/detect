"""external-resources-scanner: every external resource a site loads.

Crawls the declared target with headless Chromium (same-origin pages only,
up to a page cap, robots.txt honoured, GET only), records every script,
stylesheet, font, frame and image per page, and reports third-party origins,
missing Subresource Integrity, mixed content and blocklisted hosts. Findings
are aggregated per origin and per check to stay under the ScanReport cap.
No body, cookie or header is ever stored or logged; URLs lose their query.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import samma_finding  # noqa: E402
from samma_finding import config  # noqa: E402

import extres_analysis as analysis  # noqa: E402
import extres_guard as guard_mod  # noqa: E402

SCANNER = "external-resources-scanner"
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "config.yaml")
CURATED_BLOCKLIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "curated-blocklist.txt")
IMAGE_CURATED_BLOCKLIST = "/data/curated-blocklist.txt"
MAX_PER_CHECK = 25
# The ids extres_analysis.summarize() can return, plus the inventory; listed
# here so the catalogue test sees them and scan() refuses anything else.
CHECK_IDS = (
    "SAMMA-EXTRES-MIXED-ACTIVE",
    "SAMMA-EXTRES-MIXED-PASSIVE",
    "SAMMA-EXTRES-SRI-MISSING",
    "SAMMA-EXTRES-THIRD-PARTY-SCRIPT",
    "SAMMA-EXTRES-THIRD-PARTY-IFRAME",
    "SAMMA-EXTRES-BLOCKLISTED",
    "SAMMA-EXTRES-INVENTORY",
)


def _int(env, section, key, default, minimum, maximum):
    try:
        value = int(float(config.setting(env, section, key, default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def settings(environ=None, cfg=None):
    """Environment > config.yaml > defaults. HTTPS by default, the port follows
    the scheme unless PORT is set. ``allow_private`` exists for the local test
    server only; the operator never sets it."""
    env = os.environ if environ is None else environ
    section = config.section(SCANNER, CONFIG_PATH, cfg)
    https, port = config.endpoint(env, section, default_https=True)
    return {
        "https": https,
        "port": port,
        "max_pages": _int(env, section, "max_pages", 20, 1, 100),
        "max_depth": _int(env, section, "max_depth", 2, 0, 5),
        "timeout": _int(env, section, "timeout", 20, 1, 120),
        "total_timeout": _int(env, section, "total_timeout", 240, 10, 780),
        "user_agent": config.setting(env, section, "user_agent", "samma-io-external-resources-scanner/1.0"),
        "no_sandbox": config.truthy(env.get("BROWSER_NO_SANDBOX", "0")),
        "allow_private": config.truthy(env.get("ALLOW_PRIVATE_TARGETS", "false")),
        "blocklist_dir": env.get("BLOCKLIST_DIR", "/blocklists"),
    }


def load_blocklist(opts):
    path = CURATED_BLOCKLIST if os.path.isfile(CURATED_BLOCKLIST) else IMAGE_CURATED_BLOCKLIST
    return guard_mod.Blocklist.load(path, opts.get("blocklist_dir"))


def classify(result, blocklist=None):
    """``(findings, inventory_evidence, inventory_raw)`` from a crawl result."""
    summary = analysis.summarize(result["pages"], result["info"], blocklist, MAX_PER_CHECK)
    evidence, raw = analysis.inventory(result["pages"], summary["stats"], result["info"], summary["dropped"])
    return summary["findings"], evidence, raw


def scan(run, opts=None, crawl_=None, psl=None, blocklist=None, guard=None):
    opts = opts or settings()
    if crawl_ is None:
        import extres_crawl
        crawl_ = extres_crawl.crawl
    psl = psl or analysis.load_psl()
    blocklist = blocklist if blocklist is not None else load_blocklist(opts)
    guard = guard or guard_mod.HostGuard(allow_private=opts.get("allow_private", False))
    result = crawl_(run.target, opts, guard, psl, psl.registrable_domain(run.target))
    findings, inv_evidence, inv_raw = classify(result, blocklist)
    scheme = "https" if opts["https"] else "http"
    for item in findings:
        if item["check_id"] not in CHECK_IDS:
            raise ValueError("unexpected check id %s" % item["check_id"])
        raw = dict(item["raw"], type="ExternalResources", target=run.target)
        run.finding(item["check_id"], run.endpoint(host=item["host"], port=item["port"], scheme=item["scheme"]),
                    evidence=item["evidence"], raw=raw)
    run.finding(CHECK_IDS[-1], run.endpoint(port=opts["port"], scheme=scheme),
                evidence=inv_evidence, raw=dict(inv_raw, target=run.target))


if __name__ == "__main__":
    samma_finding.main(SCANNER, scan)
