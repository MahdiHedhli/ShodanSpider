#!/usr/bin/env python3
"""Passive Shodan IP export with clean parsing and bounded pagination.

The anonymous Shodan facet page exposes one visible page and ignores a
``page=`` parameter. ``--mode facet`` therefore fetches that page once and
parses rendered IP labels instead of scraping arbitrary text from URLs.

Real pagination is available through Shodan's official host-search API with
``--mode api`` and an API key. It is bounded by ``--max-pages`` and throttled
by ``--delay``. This tool never connects to returned hosts.
"""

from __future__ import annotations

import argparse
import html.parser
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable


FACET_URL = "https://www.shodan.io/search/facet"
API_URL = "https://api.shodan.io/shodan/host/search"
USER_AGENT = "ShodanSpider-local/3.0 (+passive result export)"
TOTAL_RE = re.compile(r"\bTotal:\s*([\d,]+)", re.IGNORECASE)


class SpiderError(RuntimeError):
    """A user-actionable request or parsing error."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def public_ipv4(value: Any) -> str | None:
    """Return a globally routable IPv4 string, or None for other values."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if not isinstance(address, ipaddress.IPv4Address) or not address.is_global:
        return None
    return str(address)


class FacetIPParser(html.parser.HTMLParser):
    """Extract displayed IP labels, never IP-like substrings from hrefs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_strong = False
        self._strong_text: list[str] = []
        self.labels: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "strong":
            self._in_strong = True
            self._strong_text = []

    def handle_data(self, data: str) -> None:
        if self._in_strong:
            self._strong_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "strong" and self._in_strong:
            value = "".join(self._strong_text).strip()
            if value:
                self.labels.append(value)
            self._in_strong = False
            self._strong_text = []


@dataclass(frozen=True)
class PageResult:
    ips: list[str]
    total: int | None


def parse_facet_page(body: str) -> PageResult:
    parser = FacetIPParser()
    parser.feed(body)
    ips = sorted({ip for label in parser.labels if (ip := public_ipv4(label))})
    total_match = TOTAL_RE.search(body)
    total = int(total_match.group(1).replace(",", "")) if total_match else None
    return PageResult(ips=ips, total=total)


def api_page_ips(payload: dict[str, Any]) -> list[str]:
    """Extract and deduplicate IPs from one official API response page."""
    out: set[str] = set()
    for match in payload.get("matches") or []:
        if not isinstance(match, dict):
            continue
        value = match.get("ip_str")
        if value is None and isinstance(match.get("ip"), int):
            try:
                value = str(ipaddress.ip_address(match["ip"]))
            except ValueError:
                value = None
        if ip := public_ipv4(value):
            out.add(ip)
    return sorted(out)


def _request(url: str, timeout: float) -> tuple[int, str]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "text/html,application/json",
            "User-Agent": USER_AGENT,
        },
        method="GET",
    )
    try:
        with OPENER.open(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        detail = body[:240].replace("\n", " ").strip()
        suffix = f": {detail}" if detail else ""
        raise SpiderError(f"HTTP {exc.code} from Shodan{suffix}") from exc
    except urllib.error.URLError as exc:
        raise SpiderError(f"request to Shodan failed: {exc.reason}") from exc


def facet_page(query: str, timeout: float) -> PageResult:
    url = FACET_URL + "?" + urllib.parse.urlencode({"query": query, "facet": "ip"})
    status, body = _request(url, timeout)
    if status != 200:
        raise SpiderError(f"HTTP {status} from Shodan facet page")
    result = parse_facet_page(body)
    if not result.ips and (result.total is None or result.total > 0):
        if re.search(r"please\s+log\s+in|login\s+to\s+use|rate\s*limit", body, re.IGNORECASE):
            raise SpiderError(
                "Shodan returned a login or rate-limit gate instead of facet results"
            )
        raise SpiderError(
            "Shodan returned no IP labels; the facet HTML may have changed or the request was gated"
        )
    return result


def api_page(api_key: str, query: str, page: int, timeout: float) -> dict[str, Any]:
    params = {"key": api_key, "query": query, "page": str(page)}
    url = API_URL + "?" + urllib.parse.urlencode(params)
    status, body = _request(url, timeout)
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise SpiderError(f"Shodan API returned non-JSON data (HTTP {status})") from exc
    if status != 200:
        message = payload.get("error") if isinstance(payload, dict) else None
        suffix = f": {message}" if message else ""
        raise SpiderError(f"Shodan API HTTP {status}{suffix}")
    if not isinstance(payload, dict):
        raise SpiderError("Shodan API returned an unexpected response shape")
    return payload


def paginate_api(
    fetch_page: Callable[[int], dict[str, Any]], max_pages: int, delay: float
) -> tuple[list[str], int | None, int]:
    """Fetch at most max_pages, stopping on exhaustion or a repeated page."""
    all_ips: set[str] = set()
    seen_page_signatures: set[tuple[str, ...]] = set()
    total: int | None = None
    pages_fetched = 0

    for page in range(1, max_pages + 1):
        if page > 1 and delay:
            time.sleep(delay)
        payload = fetch_page(page)
        pages_fetched += 1
        if total is None and isinstance(payload.get("total"), int):
            total = payload["total"]
        page_ips = api_page_ips(payload)
        signature = tuple(page_ips)
        if signature in seen_page_signatures:
            break
        seen_page_signatures.add(signature)
        all_ips.update(page_ips)
        matches = payload.get("matches") or []
        if not matches or len(matches) < 100:
            break

    return sorted(all_ips), total, pages_fetched


def write_output(path: str, ips: list[str], metadata: dict[str, Any], fmt: str) -> None:
    if fmt == "text":
        content = "".join(f"{ip}\n" for ip in ips)
    elif fmt == "json":
        content = json.dumps({**metadata, "ips": ips}, indent=2) + "\n"
    else:
        content = "ip\n" + "".join(f"{ip}\n" for ip in ips)
    if path == "-":
        sys.stdout.write(content)
    else:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Passively export IP labels from Shodan's facet page or API."
    )
    query = parser.add_mutually_exclusive_group(required=True)
    query.add_argument("-q", "--query", help="Shodan search query")
    query.add_argument("-cve", metavar="CVE", help="Search vuln:CVE")
    parser.add_argument(
        "--mode",
        choices=("facet", "api"),
        default="facet",
        help="facet is no-key/one-page; api supports official pagination",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("SHODAN_API_KEY"),
        help="Shodan API key; may also be supplied via SHODAN_API_KEY",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=1,
        help="maximum API pages to fetch (default: 1; explicit bounded opt-in)",
    )
    parser.add_argument(
        "--delay", type=float, default=1.5, help="seconds between API pages (default: 1.5)"
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("-o", "--output", help="output path; use - for stdout")
    parser.add_argument("--format", choices=("text", "json", "csv"), default="text")
    args = parser.parse_args(argv)
    if args.max_pages < 1 or args.max_pages > 1000:
        parser.error("--max-pages must be between 1 and 1000")
    if args.delay < 0:
        parser.error("--delay cannot be negative")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.mode == "api" and not args.api_key:
        parser.error("--mode api requires --api-key or SHODAN_API_KEY")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    query = args.query or f"vuln:{args.cve}"
    try:
        if args.mode == "facet":
            result = facet_page(query, args.timeout)
            ips, total, pages_fetched = result.ips, result.total, 1
            if args.max_pages > 1:
                print(
                    "note: Shodan's anonymous facet page has no working pagination; "
                    "use --mode api for page traversal",
                    file=sys.stderr,
                )
        else:
            ips, total, pages_fetched = paginate_api(
                lambda page: api_page(args.api_key, query, page, args.timeout),
                args.max_pages,
                args.delay,
            )
    except SpiderError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    metadata = {
        "query": query,
        "mode": args.mode,
        "pages_fetched": pages_fetched,
        "total_reported": total,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
    }
    if args.output:
        write_output(args.output, ips, metadata, args.format)
        print(f"saved {len(ips)} unique IPs to {args.output}")
    else:
        write_output("-", ips, metadata, args.format)
        print(f"retrieved {len(ips)} unique IPs; pages fetched: {pages_fetched}", file=sys.stderr)
    if total is not None and len(ips) < total:
        print(
            f"note: Shodan reported {total:,} matches; this run retrieved {len(ips):,}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
