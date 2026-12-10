"""The headless-Chromium crawl of external-resources-scanner.

Loads the start page of the declared target, then follows same-origin links
breadth first up to ``max_pages`` pages and ``max_depth`` levels, honouring
robots.txt. It sends only GET requests (every other method is aborted), never
fills or submits a form, never stores a body, and never reads or logs
cookies or headers. Every request the browser makes is checked by the host
guard first, so a redirect or a resource that resolves to a private or
link-local address is aborted.

Playwright is imported lazily: the unit tests inject a fake ``crawl_`` into
``scan.py`` and never load it.
"""

import re
import time
import urllib.parse
import urllib.robotparser

import extres_analysis as analysis
from extres_guard import BlockedAddress

ROBOTS_AGENT = "samma-io"
SKIP_EXTENSIONS = (
    ".pdf", ".zip", ".gz", ".tgz", ".rar", ".7z", ".exe", ".dmg", ".iso", ".mp3", ".mp4", ".avi",
    ".mov", ".webm", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".css", ".js",
    ".json", ".xml", ".woff", ".woff2", ".ttf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
)
MAX_LINKS_PER_PAGE = 200
MAX_ROBOTS_BYTES = 512 * 1024
MAX_SCRIPT_BYTES = 2 * 1024 * 1024

DOM_SCRIPT = """() => {
  const out = [];
  const add = (type, el, attr) => {
    const url = el.getAttribute(attr);
    if (!url || url.startsWith('data:') || url.startsWith('blob:')) return;
    let abs; try { abs = new URL(url, document.baseURI).href; } catch (e) { return; }
    out.push({type, url: abs, integrity: !!el.getAttribute('integrity'),
              crossorigin: el.getAttribute('crossorigin')});
  };
  document.querySelectorAll('script[src]').forEach(e => add('script', e, 'src'));
  document.querySelectorAll('link[rel~="stylesheet"][href]').forEach(e => add('style', e, 'href'));
  document.querySelectorAll('iframe[src], frame[src]').forEach(e => add('iframe', e, 'src'));
  document.querySelectorAll('img[src]').forEach(e => add('image', e, 'src'));
  document.querySelectorAll('video[src], audio[src], source[src], track[src]').forEach(e => add('media', e, 'src'));
  document.querySelectorAll('object[data]').forEach(e => add('other', e, 'data'));
  document.querySelectorAll('embed[src]').forEach(e => add('other', e, 'src'));
  const links = [];
  document.querySelectorAll('a[href]').forEach(a => { if (links.length < %d) links.push(a.href); });
  return {resources: out, links};
}""" % MAX_LINKS_PER_PAGE


def start_url(target, https, port):
    scheme = "https" if https else "http"
    default = 443 if https else 80
    host = target if ":" not in target else "[%s]" % target
    netloc = host if port == default else "%s:%d" % (host, port)
    return "%s://%s/" % (scheme, netloc)


def same_origin(url, origin):
    return analysis.split_origin(url) == origin


def crawlable_links(links, origin, seen_paths):
    """Same-origin http(s) links worth visiting, one per path (a query string
    does not make a new page: calendars and sort orders are crawl traps)."""
    found = []
    for link in links:
        if not same_origin(link, origin):
            continue
        parts = urllib.parse.urlsplit(link)
        path = parts.path or "/"
        if path.lower().endswith(SKIP_EXTENSIONS):
            continue
        key = (parts.netloc.lower(), path)
        if key in seen_paths:
            continue
        seen_paths.add(key)
        found.append(urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, parts.query, "")))
    return found


def map_type(resource_type, is_subframe_document):
    if resource_type == "document":
        return "iframe" if is_subframe_document else "other"
    return {"script": "script", "stylesheet": "style", "font": "font", "image": "image",
            "media": "media", "texttrack": "media", "xhr": "xhr", "fetch": "xhr"}.get(resource_type, "other")


def parse_robots(status, text):
    """A robots.txt parser for the crawl: 4xx or missing allows everything,
    5xx allows nothing but the start page (RFC 9309)."""
    parser = urllib.robotparser.RobotFileParser()
    if status == 200:
        parser.parse(text.splitlines())
        return parser, "rules"
    if status is not None and 400 <= status < 500:
        parser.parse([])
        return parser, "none"
    parser.parse(["User-agent: *", "Disallow: /"])
    return parser, "unreachable"


def crawl(target, opts, guard, psl, target_registrable, script_hook=None):
    """Run the crawl and return ``{"start_url", "pages", "info"}``.

    ``script_hook(url, body)`` (the retire.js pass) is called once per distinct
    script, up to ``max_scripts``, with the script fetched directly through the
    browser context after the host guard has approved every hop (no redirect
    to a non-public address, at most ``MAX_SCRIPT_BYTES``). Its return value
    lands in ``result["scripts"][stripped_url]``; the body is dropped.

    Raises when the start page cannot be loaded at all: there is nothing to
    judge then, and the run fails like the other web scanners do.
    """
    from playwright.sync_api import sync_playwright  # lazy: not in the unit tests

    guard.check(target)
    start = start_url(target, opts["https"], opts["port"])
    origin = analysis.split_origin(start)
    deadline = time.monotonic() + opts["total_timeout"]
    info = {"max_pages": opts["max_pages"], "max_depth": opts["max_depth"], "robots": "none",
            "skipped_robots": 0, "skipped_cap": 0, "blocked_requests": [], "aborted_methods": 0,
            "off_origin_navigations": 0, "truncated": []}
    pages = []
    script_urls = {}  # stripped url -> url as the page wrote it (in memory only)
    scripts = {}

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True, chromium_sandbox=not opts["no_sandbox"],
            args=["--disable-dev-shm-usage", "--disable-gpu", "--no-first-run",
                  "--disable-background-networking", "--disable-component-update",
                  "--mute-audio"])
        try:
            context = browser.new_context(
                ignore_https_errors=True, user_agent=opts["user_agent"], service_workers="block",
                accept_downloads=False, viewport={"width": 1280, "height": 800})
            context.set_default_timeout(opts["timeout"] * 1000)

            def route(route_, request):
                parts = urllib.parse.urlsplit(request.url)
                if parts.scheme in ("data", "blob", "about"):
                    return route_.continue_()
                if parts.scheme not in ("http", "https"):
                    return route_.abort("blockedbyclient")
                if request.method not in ("GET", "HEAD"):
                    info["aborted_methods"] += 1
                    return route_.abort("blockedbyclient")
                try:
                    guard.check(parts.hostname)
                except BlockedAddress as exc:
                    if len(info["blocked_requests"]) < 20:
                        info["blocked_requests"].append({"host": parts.hostname, "reason": str(exc)})
                    return route_.abort("blockedbyclient")
                if request.is_navigation_request() and request.frame.parent_frame is None \
                        and not same_origin(request.url, origin):
                    info["off_origin_navigations"] += 1
                    return route_.abort("blockedbyclient")
                return route_.continue_()

            context.route("**/*", route)

            robots = _fetch_robots(context, start, opts, info)
            seen_paths = {(urllib.parse.urlsplit(start).netloc.lower(), "/")}
            queue = [(start, 0)]
            while queue:
                if len(pages) >= opts["max_pages"]:
                    info["skipped_cap"] += len(queue)
                    info["truncated"].append("page cap")
                    break
                if time.monotonic() > deadline:
                    info["truncated"].append("time limit")
                    break
                url, depth = queue.pop(0)
                if pages and not robots.can_fetch(ROBOTS_AGENT, url):
                    info["skipped_robots"] += 1
                    continue
                record, links = _visit(context, url, depth, opts, psl, target_registrable, origin, pages)
                for raw in record.pop("_script_urls", ()):
                    script_urls.setdefault(analysis.strip_url(raw), raw)
                pages.append(record)
                if not pages[0].get("status") and len(pages) == 1:
                    raise RuntimeError("start page could not be loaded: %s" % record.get("error", "no response"))
                if depth < opts["max_depth"]:
                    for link in crawlable_links(links, origin, seen_paths):
                        queue.append((link, depth + 1))
            if script_hook is not None:
                _analyze_scripts(context, script_urls, script_hook, guard, opts, deadline, scripts, info)
        finally:
            browser.close()
    info["truncated"] = sorted(set(info["truncated"]))
    return {"start_url": start, "pages": pages, "info": info, "scripts": scripts}


def _fetch_script(context, url, guard, opts):
    """The body of one script, or ``None``. Redirects are followed by hand so
    every hop passes the host guard."""
    for _hop in range(4):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return None
        guard.check(parts.hostname)
        response = context.request.get(url, timeout=opts["timeout"] * 1000, max_redirects=0,
                                       fail_on_status_code=False)
        if response.status in (301, 302, 303, 307, 308):
            location = response.headers.get("location")
            if not location:
                return None
            url = urllib.parse.urljoin(url, location)
            continue
        if response.status != 200:
            return None
        length = response.headers.get("content-length", "")
        if length.isdigit() and int(length) > MAX_SCRIPT_BYTES:
            return None
        body = response.body()
        return body[:MAX_SCRIPT_BYTES]
    return None


def _analyze_scripts(context, script_urls, hook, guard, opts, deadline, scripts, info):
    for stripped, raw in sorted(script_urls.items())[:opts["max_scripts"]]:
        if time.monotonic() > deadline:
            info["truncated"].append("time limit")
            break
        item = {"fetched": False, "size": None, "detections": []}
        try:
            body = _fetch_script(context, raw, guard, opts)
            if body is not None:
                item["fetched"], item["size"] = True, len(body)
            item["detections"] = hook(raw, body)
        except Exception as exc:
            item["error"] = type(exc).__name__
        scripts[stripped] = item
    if len(script_urls) > opts["max_scripts"]:
        info["truncated"].append("script cap")


def _fetch_robots(context, start, opts, info):
    url = urllib.parse.urljoin(start, "/robots.txt")
    try:
        response = context.request.get(url, timeout=opts["timeout"] * 1000, max_redirects=3,
                                       fail_on_status_code=False)
        text = response.body()[:MAX_ROBOTS_BYTES].decode("utf-8", errors="replace")
        parser, info["robots"] = parse_robots(response.status, text)
    except Exception:
        parser, info["robots"] = parse_robots(None, "")
    return parser


def _visit(context, url, depth, opts, psl, target_registrable, origin, pages):
    page = context.new_page()
    network = {}
    record = {"url": analysis.strip_url(url), "depth": depth, "status": None, "resources": []}
    links = []

    def on_request(request):
        try:
            sub = request.frame.parent_frame is not None
            initiator = request.frame.url
        except Exception:
            sub, initiator = False, None
        if request.is_navigation_request() and not sub:
            return  # the page itself
        network[request] = {"url": request.url, "type": map_type(request.resource_type, sub),
                            "initiator": initiator, "status": None, "size": None}

    def on_response(response):
        item = network.get(response.request)
        if item is None:
            return
        item["status"] = response.status
        length = response.headers.get("content-length", "")
        item["size"] = int(length) if length.isdigit() else None

    page.on("request", on_request)
    page.on("response", on_response)
    try:
        response = page.goto(url, wait_until="load", timeout=opts["timeout"] * 1000)
        record["status"] = response.status if response else None
        try:
            page.wait_for_load_state("networkidle", timeout=min(5000, opts["timeout"] * 1000))
        except Exception:
            pass
        dom = page.evaluate(DOM_SCRIPT)
        links = dom["links"]
        record["resources"] = analysis.merge_resources(
            list(network.values()), dom["resources"], page.url, target_registrable, psl)
        record["_script_urls"] = [i["url"] for i in list(network.values()) + dom["resources"]
                                  if i["type"] == "script" and i["url"].startswith(("http://", "https://"))]
    except Exception as exc:
        message = str(exc).splitlines()[0] if str(exc) else ""
        record["error"] = "%s: %s" % (type(exc).__name__, re.sub(r"\?\S*", "", message)[:200])
        if network:
            record["resources"] = analysis.merge_resources(list(network.values()), [], url, target_registrable, psl)
    finally:
        page.close()
    return record, links
