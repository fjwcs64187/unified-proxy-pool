#!/usr/bin/env python3
"""Curated HTTP proxy harvester & ASN purity screener.

Zero external dependencies (Python 3.11+ standard library only).
- Loads BGP-verified residential ASNs from nanoip-org/residential-asn-dataset.
- Fetches many public HTTP proxy sources concurrently (see sources.py).
- Dedupes sources (URL, mirror) and proxies (IP:PORT, exit IP, ports per IP).
- Tests reachability/latency/exit IP against cloudflare.com/cdn-cgi/trace in parallel.
- Enriches exit IPs via ip-api.com batch endpoint (100 IPs per request).
- Scores purity & pushes qualified nodes to TESTER_URL/api/import when TESTER_API_TOKEN is set.
"""
from __future__ import annotations

import bisect
import collections
import concurrent.futures
import gzip
import ipaddress
import json
import math
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from sources import SOURCES, Source, dedupe_sources, source_tier
from external_screen import screen_with_proxyscrape

# Persistent cache directory. GitHub Actions caches this directory between runs
# so ASN datasets and source health survive across scheduled executions.
CACHE_DIR = os.environ.get("CACHE_DIR") or ".cache"


def _cache_path(name: str) -> str:
    return os.path.join(CACHE_DIR, name)


def _read_json_cache(name: str, ttl: float) -> Any | None:
    path = _cache_path(name)
    try:
        if time.time() - os.path.getmtime(path) > ttl:
            return None
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _write_json_cache(name: str, data: Any) -> None:
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        path = _cache_path(name)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def load_source_health() -> dict[str, dict[str, Any]]:
    data = _read_json_cache("source_health.json", float("inf"))
    return data if isinstance(data, dict) else {}


def save_source_health(state: dict[str, dict[str, Any]]) -> None:
    _write_json_cache("source_health.json", state)

ASN_DATASET_URL = (
    "https://raw.githubusercontent.com/nanoip-org/residential-asn-dataset/"
    "main/data/residential-asns.json"
)
# Free IPv4 prefix -> ASN/org table (updated hourly), used for local, fast
# residential/datacenter classification without depending on ip-api.com.
IP2ASN_URL = "https://iptoasn.com/data/ip2asn-v4.tsv.gz"
TRACE_URL = "https://cloudflare.com/cdn-cgi/trace"
# (name, url, check mode/marker). trace = Cloudflare trace body; other values
# are lower-case markers that must appear in a HTTP 200 HTML response.
AI_CHECK_TARGETS = (
    ("chatgpt", "https://auth.openai.com/log-in", "openai"),
    ("claude", "https://claude.ai/login", "claude"),
    ("gemini", "https://gemini.google.com/", "gemini"),
    ("muse", "https://muse.ai/", "muse"),
)
BLOCK_BODY_MARKERS = (
    "just a moment",
    "datadome",
    "geo.captcha-delivery.com",
    "access denied",
    "cf-mitigated",
)
# Common infrastructure/platforms are tracked separately from AI services so
# their pass rate does not distort the AI-provider statistics.
INFRA_CHECK_TARGETS = (
    ("aws", "https://aws.amazon.com/", "amazon"),
    ("cloudflare", "https://www.cloudflare.com/", "cloudflare"),
)
AI_PROVIDER_NAMES = tuple(name for name, _, _ in AI_CHECK_TARGETS)
INFRA_PROVIDER_NAMES = ("github", "microsoft") + tuple(name for name, _, _ in INFRA_CHECK_TARGETS)
ALL_PROVIDER_NAMES = AI_PROVIDER_NAMES + INFRA_PROVIDER_NAMES
HUMAN_INTEL_URL = "https://api.ffraud.com/public/ip/{ip}"
# Skip countries commonly geo-blocked by OpenAI / Anthropic when AI filter is enabled
AI_BLOCKED_COUNTRIES = {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"}
GITHUB_SIGNUP_URL = "https://github.com/signup"
GITHUB_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
    "Upgrade-Insecure-Requests": "1",
}
GITHUB_HARD_BLOCK_MARKERS = (
    "access is temporarily restricted",
    "访问暂时受限",
    "dd-response-page--hard-block",
    "we detected unusual activity",
    "you have been blocked",
    "you have been temporarily blocked",
)
GITHUB_CHALLENGE_MARKERS = (
    "captcha-delivery",
    "datadome",
    "please enable js and disable any ad blocker",
    "geo.captcha-delivery",
)
MICROSOFT_SIGNUP_URL = "https://signup.live.com/signup"
MICROSOFT_HEADERS = GITHUB_HEADERS
# Normal Microsoft signup pages include arkose/captcha config JSON even when no
# challenge is shown. Only block/challenge page markers count as failure.
MICROSOFT_HARD_BLOCK_MARKERS = (
    "access is temporarily restricted",
    "访问暂时受限",
    "unusual activity",
    "we detected unusual activity",
    "you have been blocked",
    "you have been temporarily blocked",
    "error 429",
)
MICROSOFT_HUMAN_MARKERS = (
    "verify you are human",
    "let's prove you're human",
    "lets prove you're human",
    "human verification",
    "please solve the puzzle",
    "enter the characters you see",
    "captcha challenge",
    "complete the security check",
)
MICROSOFT_SIGNUP_MARKERS = (
    "urlcreateaccount",
    "checkavailablesignin",
    "arrdomainlist",
    "outlook.com",
    "hotmail.com",
)

# Proxy sources migrated from proxine, proxy-scraper-checker, proxy-list and
# ProxyScraper are defined in sources.py. URLs are deduplicated there.
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IP_PORT_RE = re.compile(rf"\b({_OCTET}(?:\.{_OCTET}){{3}}):([1-9]\d{{0,4}})\b")
# Ports that almost always belong to SOCKS proxies, not HTTP proxies.
SOCKS_FAMILY_PORTS = frozenset({
    1080, 1081, 1085, 1086, 1087, 1088, 1090, 1091, 1888, 4145, 4153,
    5678, 7777, 7890, 9050, 9051,
})
MAX_SOURCE_BYTES = 8 * 1024 * 1024

ISP_HINTS = (
    "comcast", "verizon", "at&t", "charter", "spectrum", "cox", "frontier",
    "ntt", "softbank", "kddi", "docomo", "bt ", "virgin media", "vodafone",
    "deutsche telekom", "orange", "singtel", "starhub", "hkt", "chunghwa",
    "bell ", "rogers", "telus", "t-mobile", "telecom", "broadband", "fiber", "cable",
)
HOSTING_HINTS = (
    "amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean", "vultr",
    "linode", "akamai", "hetzner", "ovh", "contabo", "oracle", "alibaba", "tencent",
    "choopa", "datacenter", "hosting", "cloud", "server", "colo", "leaseweb", "m247",
)


def fetch_text(url: str, timeout: float = 10.0, retries: int = 1) -> str:
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "proxy-harvester/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(MAX_SOURCE_BYTES).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            last_err = exc
            if attempt < retries:
                delay = 2.0 * (attempt + 1) if exc.code in (429, 502, 503, 504) else 0.5
                time.sleep(delay)
        except Exception as exc:  # noqa: BLE001 - keep other sources going
            last_err = exc
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
    assert last_err is not None
    raise last_err


def fetch_bytes(url: str, timeout: float = 20.0, retries: int = 1, max_bytes: int = 64 * 1024 * 1024) -> bytes:
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "proxy-harvester/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(max_bytes)
        except urllib.error.HTTPError as exc:
            last_err = exc
            if attempt < retries:
                delay = 2.0 * (attempt + 1) if exc.code in (429, 502, 503, 504) else 0.5
                time.sleep(delay)
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
    assert last_err is not None
    raise last_err


def load_residential_asns() -> set[int]:
    ttl = float(os.environ.get("ASN_CACHE_TTL") or "86400")
    cached = _read_json_cache("residential_asns.json", ttl)
    if isinstance(cached, list) and cached:
        return {int(x) for x in cached}
    try:
        data = json.loads(fetch_text(ASN_DATASET_URL, timeout=12))
        asns: set[int] = set()
        for c in data.get("countries") or []:
            for item in c.get("asns") or []:
                num = int(item.get("asn") or 0)
                if num > 0:
                    asns.add(num)
        if asns:
            _write_json_cache("residential_asns.json", sorted(asns))
        return asns
    except Exception as exc:
        stale = _read_json_cache("residential_asns.json", float("inf"))
        if isinstance(stale, list) and stale:
            print(f"[warn] ASN dataset load failed: {exc}; using cached copy", file=sys.stderr)
            return {int(x) for x in stale}
        print(f"[warn] ASN dataset load failed: {exc}", file=sys.stderr)
        return set()


class Ip2AsnTable:
    """Sorted IPv4 range table: start/end -> (asn, org) and country code."""

    def __init__(self) -> None:
        self.starts: list[int] = []
        self.entries: list[tuple[int, int, str, str]] = []
        self.countries: list[str] = []

    def __len__(self) -> int:
        return len(self.entries)

    def lookup(self, ip: str) -> tuple[int, str] | None:
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None
        idx = bisect.bisect_right(self.starts, n) - 1
        if idx < 0:
            return None
        start, end, asn, org = self.entries[idx]
        if start <= n <= end:
            return asn, org
        return None

    def country_for(self, ip: str) -> str:
        """Return the ISO-2 country from the local ip2asn table (or '')."""
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return ""
        idx = bisect.bisect_right(self.starts, n) - 1
        if idx < 0 or idx >= len(self.entries):
            return ""
        start, end, _asn, _org = self.entries[idx]
        if start <= n <= end:
            return self.countries[idx].upper() if idx < len(self.countries) else ""
        return ""


def _load_ip2asn_raw() -> bytes | None:
    path = _cache_path("ip2asn-v4.tsv.gz")
    ttl = float(os.environ.get("IP2ASN_CACHE_TTL") or str(7 * 86400))
    try:
        if time.time() - os.path.getmtime(path) <= ttl:
            with open(path, "rb") as f:
                return f.read()
    except Exception:
        pass
    try:
        raw = fetch_bytes(IP2ASN_URL, timeout=25, retries=1)
        try:
            os.makedirs(CACHE_DIR, exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(raw)
            os.replace(tmp, path)
        except Exception:
            pass
        return raw
    except Exception as exc:
        try:
            with open(path, "rb") as f:
                print(f"[warn] ip2asn refresh failed: {exc}; using cached copy", file=sys.stderr)
                return f.read()
        except Exception:
            print(f"[warn] ip2asn dataset load failed: {exc}", file=sys.stderr)
            return None


def load_ip2asn() -> Ip2AsnTable:
    table = Ip2AsnTable()
    raw_bytes = _load_ip2asn_raw()
    if raw_bytes is None:
        return table
    try:
        raw = gzip.decompress(raw_bytes)
    except Exception as exc:
        print(f"[warn] ip2asn decompress failed: {exc}", file=sys.stderr)
        return table
    rows: list[tuple[int, int, int, str, str]] = []
    for line in raw.decode("utf-8", "replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        try:
            start = int(ipaddress.IPv4Address(parts[0]))
            end = int(ipaddress.IPv4Address(parts[1]))
            asn = int(parts[2] or 0)
        except ValueError:
            continue
        org = parts[4].strip()
        # ASN 0 means not routed; keep the row so lookups still resolve ranges.
        rows.append((start, end, asn, parts[3].strip(), org))
    rows.sort(key=lambda r: r[0])
    table.starts = [r[0] for r in rows]
    table.entries = [(r[0], r[1], r[2], r[4]) for r in rows]
    table.countries = [r[3] for r in rows]
    return table


def is_public_ipv4(ip: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip).is_global
    except ValueError:
        return False


def _proxy_from_dict(item: dict[str, Any]) -> str | None:
    """Extract ip:port from a JSON object, filtering non-HTTP protocols."""
    ip = item.get("ip") or item.get("host") or item.get("address")
    port = item.get("port")
    if not ip or port is None:
        return None
    proto_fields = [
        item.get(key) for key in ("type", "protocol", "protocols", "proto") if item.get(key)
    ]
    if proto_fields:
        parts: list[str] = []
        for value in proto_fields:
            if isinstance(value, list):
                parts.extend(map(str, value))
            else:
                parts.append(str(value))
        if "http" not in " ".join(parts).lower():
            return None
    ip = str(ip).strip()
    port_text = str(port).strip()
    if not port_text.isdigit() or not is_public_ipv4(ip):
        return None
    port_num = int(port_text)
    if not (1 <= port_num <= 65535) or port_num in SOCKS_FAMILY_PORTS:
        return None
    return f"{ip}:{port_num}"


def _walk_json_proxies(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, dict):
        px = _proxy_from_dict(obj)
        if px:
            out.append(px)
        for value in obj.values():
            if isinstance(value, (dict, list)):
                out.extend(_walk_json_proxies(value))
    elif isinstance(obj, list):
        for value in obj:
            if isinstance(value, (dict, list)):
                out.extend(_walk_json_proxies(value))
    return out


def parse_text(text: str) -> list[str]:
    out: list[str] = []
    for m in IP_PORT_RE.finditer(text):
        ip, port = m.group(1), int(m.group(2))
        if 1 <= port <= 65535 and port not in SOCKS_FAMILY_PORTS and is_public_ipv4(ip):
            out.append(f"{ip}:{port}")
    return out


def parse_ndjson(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            px = _proxy_from_dict(obj)
            if px:
                out.append(px)
    return out


def parse_stamparm(text: str) -> list[str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    return _walk_json_proxies(data)


def parse_geonode(text: str) -> list[str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = data.get("data") if isinstance(data, dict) else data
    return _walk_json_proxies(rows)


def parse_json(text: str) -> list[str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    return _walk_json_proxies(data)


PARSERS = {
    "text": parse_text,
    "ndjson": parse_ndjson,
    "stamparm": parse_stamparm,
    "geonode": parse_geonode,
    "json": parse_json,
}


def _page_url(url: str, page: int) -> str:
    p = urlparse(url)
    q = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != "page"]
    q.append(("page", str(page)))
    return urlunparse(p._replace(query=urlencode(q)))


def _collect_geonode_pages(url: str, first_text: str, timeout: float) -> str:
    """Walk every geonode page (API max limit=500) until total is reached."""
    data = json.loads(first_text)
    rows = list(data.get("data") or []) if isinstance(data, dict) else []
    total = int(data.get("total") or 0) if isinstance(data, dict) else 0
    limit = int(data.get("limit") or len(rows) or 500) if isinstance(data, dict) else 500
    if limit <= 0:
        limit = 500
    pages = min(max(1, (total + limit - 1) // limit), 200)
    for page in range(2, pages + 1):
        try:
            more = json.loads(fetch_text(_page_url(url, page), timeout=timeout, retries=1))
        except Exception:
            break
        batch = more.get("data") if isinstance(more, dict) else None
        if not batch:
            break
        rows.extend(batch)
    return json.dumps({"data": rows})


def _collect_litport_pages(url: str, first_text: str, timeout: float) -> str:
    """Walk litport pages until an empty/short page is returned."""
    rows = json.loads(first_text)
    if not isinstance(rows, list):
        return first_text
    q = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
    try:
        limit = max(1, int(q.get("limit") or 1000))
    except ValueError:
        limit = 1000
    if len(rows) >= limit:
        for page in range(2, 51):
            try:
                batch = json.loads(fetch_text(_page_url(url, page), timeout=timeout, retries=1))
            except Exception:
                break
            if not isinstance(batch, list) or not batch:
                break
            rows.extend(batch)
            if len(batch) < limit:
                break
    return json.dumps(rows)


def fetch_source(source: Source, timeout: float) -> tuple[Source, list[str], str | None]:
    try:
        text = fetch_text(source.url, timeout=timeout, retries=2)
    except Exception as exc:  # noqa: BLE001
        return source, [], f"{type(exc).__name__}: {exc}"
    host = (urlparse(source.url).hostname or "").lower()
    try:
        if host == "proxylist.geonode.com" and source.parser == "geonode":
            text = _collect_geonode_pages(source.url, text, timeout)
        elif host == "litport.net" and source.parser == "json":
            text = _collect_litport_pages(source.url, text, timeout)
    except Exception as exc:  # noqa: BLE001
        return source, [], f"paginate error: {exc}"
    parser = PARSERS.get(source.parser, parse_text)
    try:
        items = list(dict.fromkeys(parser(text)))
    except Exception as exc:  # noqa: BLE001
        return source, [], f"parse error: {exc}"
    return source, items, None


def gather_candidates(
    per_source_limit: int = 0,
    max_total: int = 100000,
    max_ports_per_ip: int = 5,
    source_workers: int = 24,
    source_timeout: float = 10.0,
    asn_lookup: Ip2AsnTable | None = None,
    preferred_countries: tuple[str, ...] = ("SG", "JP", "US", "GB", "NZ"),
    secondary_countries: tuple[str, ...] = (
        "DE", "FR", "IT", "ES", "NL", "IE", "CH", "SE", "NO", "DK", "FI",
        "AT", "BE", "PL", "CZ", "PT", "HU", "RO", "BG", "HR", "SK", "SI",
        "LT", "LV", "EE", "IS", "LI", "LU", "MT", "CY", "GR",
        "AU", "CA", "KR", "TW", "IN", "BR", "MX", "AE", "IL",
    ),
    excluded_countries: tuple[str, ...] = tuple(sorted(AI_BLOCKED_COUNTRIES)),
) -> list[tuple[str, str]]:
    """Gather candidate HTTP proxies from all deduplicated sources.

    AI-blocked countries are dropped during selection (using the local ip2asn
    country lookup) so they never consume probe/intel budget.

    Selection order:
    1. Every candidate from high-quality sources first (source_tier()==0),
       ordered by country preference (SG/JP/US plus GPT-offer countries).
    2. Remaining budget is filled from medium/low sources with weighted quotas
       (sqrt(list size) * quality factor), also country-preferenced.

    Sources are fetched concurrently and sampled round-robin so a single huge
    list cannot fill the whole candidate budget. Duplicate IP:PORT entries are
    dropped, and one IP may contribute at most ``max_ports_per_ip`` ports.
    """
    sources = dedupe_sources([(s.url, s.parser) for s in SOURCES])
    # Limit concurrent requests per host so APIs (proxy-list.download,
    # proxyscrape, geonode, ...) do not answer 429 Too Many Requests.
    host_limits = {"raw.githubusercontent.com": source_workers, "gitlab.com": 4}
    host_sems: dict[str, threading.Semaphore] = {}
    sem_lock = threading.Lock()
    health = load_source_health()
    now_ts = time.time()
    cooldown_disable = os.environ.get("SOURCE_COOLDOWN_DISABLE", "0") == "1"
    cooldown_base = int(os.environ.get("SOURCE_COOLDOWN_SEC") or "21600")
    skipped_cooldown = 0

    def fetch_limited(source: Source) -> tuple[Source, list[str], str | None]:
        entry = health.get(source.name) if isinstance(health, dict) else None
        if isinstance(entry, dict) and not cooldown_disable:
            until = float(entry.get("cooldown_until") or 0)
            if until > now_ts:
                mins = max(1, int((until - now_ts) / 60))
                return (source, [], f"cooldown {mins}m")
        host = (urlparse(source.url).hostname or "").lower()
        with sem_lock:
            sem = host_sems.get(host)
            if sem is None:
                sem = threading.Semaphore(host_limits.get(host, 1))
                host_sems[host] = sem
        with sem:
            return fetch_source(source, source_timeout)

    results: list[tuple[Source, list[str], str | None]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=source_workers) as ex:
        results = list(ex.map(fetch_limited, sources))

    ok = 0
    failed = 0
    raw_count = 0
    high_sources: list[tuple[str, list[str]]] = []
    other_sources: list[tuple[str, list[str], float]] = []
    for source, items, error in results:
        entry = health.get(source.name) if isinstance(health, dict) else None
        if not isinstance(entry, dict):
            entry = {}
        if error:
            if str(error).startswith("cooldown "):
                skipped_cooldown += 1
                print(f"[source] {source.name}: SKIP ({error})")
                continue
            failed += 1
            fail_count = int(entry.get("fail_count") or 0) + 1
            low = str(error).lower()
            if "429" in low or "403" in low or "too many" in low:
                cooldown = cooldown_base
            else:
                cooldown = min(cooldown_base, 900 * (2 ** min(fail_count - 1, 4)))
            entry.update(
                fail_count=fail_count,
                last_fail_ts=int(now_ts),
                last_error=str(error)[:160],
                cooldown_until=int(now_ts + cooldown),
            )
            health[source.name] = entry
            print(f"[source] {source.name}: FAILED ({error}); cooldown {cooldown // 60}m")
            continue
        ok += 1
        raw_count += len(items)
        entry.update(
            fail_count=0,
            cooldown_until=0,
            last_ok_ts=int(now_ts),
            last_count=len(items),
            last_error="",
        )
        health[source.name] = entry
        pool = items[:per_source_limit] if per_source_limit > 0 else items
        print(f"[source] {source.name}: {len(pool)} proxies")
        if not pool:
            continue
        tier = source_tier(source.name)
        if tier == 0:
            high_sources.append((source.name, pool))
        else:
            factor = 0.85 if tier == 1 else 0.35
            other_sources.append((source.name, pool, factor))
    save_source_health(health)

    primary = {c.strip().upper() for c in preferred_countries if c and c.strip()}
    secondary = {c.strip().upper() for c in secondary_countries if c and c.strip()} - primary
    excluded = {c.strip().upper() for c in excluded_countries if c and c.strip()}

    seen: set[str] = set()
    per_ip_ports: dict[str, set[int]] = {}
    out: list[tuple[str, str]] = []
    blocked_excluded = 0

    def country_priority(ip: str) -> int | None:
        cc = asn_lookup.country_for(ip) if asn_lookup else ""
        if cc in excluded:
            return None
        if cc in primary:
            return 0
        if cc in secondary:
            return 1
        return 2

    def add_proxy(source_name: str, px: str) -> bool:
        if px in seen:
            return False
        ip, port_text = px.rsplit(":", 1)
        port = int(port_text)
        ports = per_ip_ports.setdefault(ip, set())
        if port in ports:
            return False
        if len(ports) >= max_ports_per_ip:
            return False
        seen.add(px)
        ports.add(port)
        out.append((source_name, f"http://{px}"))
        return True

    def split_buckets(pool: list[str]) -> list[collections.deque[str]]:
        nonlocal blocked_excluded
        buckets: list[collections.deque[str]] = [collections.deque(), collections.deque(), collections.deque()]
        for px in pool:
            if ":" not in px:
                continue
            ip = px.rsplit(":", 1)[0]
            prio = country_priority(ip)
            if prio is None:
                blocked_excluded += 1
                continue
            buckets[prio].append(px)
        return buckets

    high_added = 0
    # Phase 1: all candidates from high-quality sources, country-preferenced.
    if high_sources:
        high_buckets = [(name, split_buckets(pool)) for name, pool in high_sources]
        for prio in range(3):
            while len(out) < max_total:
                progressed = False
                for name, buckets in high_buckets:
                    if len(out) >= max_total:
                        break
                    q = buckets[prio]
                    while q:
                        if add_proxy(name, q.popleft()):
                            progressed = True
                            break
                if not progressed:
                    break
        high_added = len(out)

    # Phase 2: fill the rest from medium/low sources using weighted quotas,
    # still preferring primary and secondary countries.
    if len(out) < max_total and other_sources:
        other_buckets = [(name, split_buckets(pool), factor) for name, pool, factor in other_sources]
        for prio in range(3):
            if len(out) >= max_total:
                break
            remaining = max_total - len(out)
            active = [(name, buckets, factor) for name, buckets, factor in other_buckets if buckets[prio]]
            if not active:
                continue
            weights = [math.sqrt(len(buckets[prio])) * factor for _name, buckets, factor in active]
            total_weight = sum(weights) or 1.0
            quotas = [
                max(1, min(len(buckets[prio]), int(round(remaining * w / total_weight))))
                for (_name, buckets, _factor), w in zip(active, weights)
            ]
            used = [0] * len(active)
            pending = collections.deque(range(len(active)))
            while len(out) < max_total and pending:
                progressed = False
                for k in list(pending):
                    if len(out) >= max_total:
                        break
                    if used[k] >= quotas[k]:
                        pending.remove(k)
                        continue
                    name, buckets, _factor = active[k]
                    q = buckets[prio]
                    while q:
                        if add_proxy(name, q.popleft()):
                            used[k] += 1
                            progressed = True
                            break
                    if not q:
                        pending.remove(k)
                if not progressed:
                    break

    preferred_count = 0
    secondary_count = 0
    for _name, url in out:
        ip = url[7:].rsplit(":", 1)[0]
        cc = asn_lookup.country_for(ip) if asn_lookup else ""
        if cc in primary:
            preferred_count += 1
        elif cc in secondary:
            secondary_count += 1
    print(
        f"[sources] ok={ok} failed={failed} skipped_cooldown={skipped_cooldown} raw={raw_count} "
        f"unique_candidates={len(out)} (max_ports_per_ip={max_ports_per_ip}, "
        f"high_quality={high_added}, preferred_primary={preferred_count}, "
        f"preferred_secondary={secondary_count}, ai_blocked_excluded={blocked_excluded})"
    )
    return out

def probe_one(item: tuple[str, str], timeout: float = 6.0) -> dict[str, Any] | None:
    source, proxy_url = item
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    req = urllib.request.Request(TRACE_URL, headers={"User-Agent": "Mozilla/5.0"})
    started = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as r:
            if r.status != 200:
                return None
            text = r.read().decode("utf-8", "replace")
    except Exception:
        return None
    latency_ms = int((time.monotonic() - started) * 1000)
    kv = dict(ln.split("=", 1) for ln in text.splitlines() if "=" in ln)
    ip = kv.get("ip", "").strip()
    loc = kv.get("loc", "XX").strip().upper()
    if not ip:
        return None
    return {"source": source, "url": proxy_url, "exit_ip": ip, "country": loc, "latency_ms": latency_ms}


def probe_worker_urls() -> list[str]:
    """Return Cloudflare Worker base URLs used for distributed probing."""
    if os.environ.get("USE_WORKER_PROBE", "1") == "0":
        return []
    raw = os.environ.get("PROBE_URLS") or os.environ.get("TESTER_URL") or ""
    urls: list[str] = []
    for part in str(raw).split(","):
        base = part.strip().rstrip("/")
        if base and base not in urls:
            urls.append(base)
    return urls


def local_probe_stream(
    candidates: list[tuple[str, str]],
    on_batch,
    probe_workers: int = 64,
    timeout: float = 6.0,
    buffer_size: int = 50,
) -> None:
    """Probe locally with a fixed worker pool and call on_batch per buffer."""
    work = collections.deque(candidates)
    work_lock = threading.Lock()
    results_q: "queue.Queue[dict[str, Any]]" = queue.Queue()
    done = threading.Event()

    def worker() -> None:
        while True:
            with work_lock:
                if not work:
                    break
                item = work.popleft()
            res = probe_one(item, timeout)
            if res is not None:
                results_q.put(res)

    threads = [
        threading.Thread(target=worker, daemon=True)
        for _ in range(max(1, min(probe_workers, 256)))
    ]
    for t in threads:
        t.start()

    def waiter() -> None:
        for t in threads:
            t.join()
        done.set()

    threading.Thread(target=waiter, daemon=True).start()
    buf: list[dict[str, Any]] = []
    while not done.is_set() or not results_q.empty():
        try:
            res = results_q.get(timeout=0.2)
        except queue.Empty:
            continue
        buf.append(res)
        if len(buf) >= max(1, buffer_size):
            on_batch(buf)
            buf = []
    if buf:
        on_batch(buf)

def batch_ip_intel(ips: list[str]) -> dict[str, dict[str, Any]]:
    unique_ips = list(dict.fromkeys(ips))
    out: dict[str, dict[str, Any]] = {}
    for i in range(0, len(unique_ips), 100):
        chunk = unique_ips[i : i + 100]
        body = json.dumps(chunk).encode("utf-8")
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=status,query,countryCode,isp,org,as,mobile,proxy,hosting",
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "proxy-harvester/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as r:
                rows = json.loads(r.read().decode("utf-8", "replace"))
            for row in rows or []:
                if isinstance(row, dict) and row.get("status") == "success":
                    out[str(row.get("query") or "")] = row
        except Exception as exc:
            print(f"[warn] ip-api batch failed: {exc}", file=sys.stderr)
    return out


def fetch_human_intel(
    ips: list[str], workers: int = 4, timeout: float = 12.0, retries: int = 4
) -> dict[str, dict[str, Any]]:
    """Query a free real IP reputation site (FFraud) for purity signals.

    FFraud returns 429 when sustained concurrency is too high. Four workers plus
    retry/backoff gives near-total coverage without 403/409/429 bursts.
    """
    unique_ips = list(dict.fromkeys(ips))

    def one(ip: str) -> tuple[str, dict[str, Any] | None]:
        for attempt in range(retries + 1):
            req = urllib.request.Request(
                HUMAN_INTEL_URL.format(ip=ip), headers={"User-Agent": "proxy-harvester/1.0"}
            )
            retry_delay: float | None = None
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    data = json.loads(r.read(64 * 1024).decode("utf-8", "replace"))
                if isinstance(data, dict) and data.get("ip") == ip:
                    return ip, data
                return ip, None
            except urllib.error.HTTPError as exc:
                try:
                    exc.read(256)
                except Exception:
                    pass
                if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    try:
                        retry_delay = float(retry_after) if retry_after else None
                    except ValueError:
                        retry_delay = None
                    if retry_delay is None or retry_delay <= 0:
                        retry_delay = min(4.0, 0.4 * (2**attempt))
                else:
                    return ip, None
            except Exception:  # noqa: BLE001 - best effort; local/ip-api still works
                if attempt < retries:
                    retry_delay = min(3.0, 0.3 * (2**attempt))
                else:
                    return ip, None
            if retry_delay is not None:
                time.sleep(retry_delay)
        return ip, None

    out: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for ip, data in ex.map(one, unique_ips):
            if data is not None:
                out[ip] = data
    return out


def classify(
    row: dict[str, Any],
    intel: dict[str, Any] | None,
    asn_set: set[int],
    asn_lookup: Ip2AsnTable | None = None,
    human: dict[str, Any] | None = None,
) -> dict[str, Any]:
    local = asn_lookup.lookup(row["exit_ip"]) if asn_lookup else None
    local_asn, local_org = local if local else (0, "")
    if not intel and not local and not human:
        return {**row, "ip_type": "unknown", "purity_score": 40, "isp_name": "", "asn": "", "asn_verified": False}
    intel = dict(intel or {})
    human = human or {}
    if human:
        geo = human.get("geo") if isinstance(human.get("geo"), dict) else {}
        intel.setdefault("isp", human.get("ISP") or human.get("organization") or "")
        intel.setdefault("org", human.get("organization") or human.get("ISP") or "")
        if human.get("ASN"):
            intel.setdefault("as", f"AS{human['ASN']}")
        if geo.get("country"):
            intel.setdefault("countryCode", geo["country"])
        intel["hosting"] = bool(intel.get("hosting") or human.get("hosting"))
        intel["proxy"] = bool(intel.get("proxy") or human.get("proxy"))
        intel["mobile"] = bool(intel.get("mobile") or human.get("mobile"))
    isp = str(intel.get("isp") or "")
    org = str(intel.get("org") or local_org)
    as_str = str(intel.get("as") or (f"AS{local_asn}" if local_asn else ""))
    hay = f"{isp} {org} {as_str}".lower()
    m = re.match(r"AS(\d+)", as_str.strip(), re.I)
    asn_num = int(m.group(1)) if m else 0
    if not asn_num and local_asn:
        asn_num = local_asn
    asn_hit = asn_num > 0 and asn_num in asn_set
    hosting = bool(intel.get("hosting")) or any(k in hay for k in HOSTING_HINTS)
    is_proxy = bool(intel.get("proxy"))
    is_mobile = bool(intel.get("mobile"))
    is_isp_hint = any(k in hay for k in ISP_HINTS)
    fraud_score = int(human.get("fraud_score") or 0) if human else 0

    if is_mobile:
        ip_type = "mobile"
    elif asn_hit and not hosting:
        ip_type = "isp" if is_isp_hint else "residential"
    elif hosting:
        ip_type = "datacenter"
    elif is_isp_hint and not is_proxy:
        ip_type = "isp"
    elif not hosting and not is_proxy:
        ip_type = "residential"
    else:
        ip_type = "datacenter"

    score = 100
    if hosting:
        score -= 45
    if is_proxy:
        score -= 35
    if asn_hit:
        score += 15
    if row["latency_ms"] > 3000:
        score -= 10
    if row["latency_ms"] > 6000:
        score -= 10
    score = max(0, min(100, score))

    # Bot / human index (0-100, higher = lower bot risk)
    human_score = 100
    if is_proxy:
        human_score -= 45
    if hosting:
        human_score -= 25
    if asn_hit:
        human_score += 15
    if is_mobile:
        human_score += 10
    if row["latency_ms"] > 3000:
        human_score -= 15
    if row["latency_ms"] > 6000:
        human_score -= 15
    # Real reputation site (FFraud): fraud_score 0-100, higher = riskier.
    if fraud_score >= 75:
        human_score -= 30
    elif fraud_score >= 40:
        human_score -= 15
    elif fraud_score >= 20:
        human_score -= 5
    if human.get("is_residential_proxy"):
        human_score -= 20
    if human.get("is_crawler"):
        human_score -= 10
    human_score = max(0, min(100, human_score))
    combined_score = round(score * 0.6 + human_score * 0.4)

    return {
        **row,
        "country": str(intel.get("countryCode") or row["country"]).upper(),
        "ip_type": ip_type,
        "purity_score": score,
        "human_score": human_score,
        "combined_score": combined_score,
        "isp_name": isp or org,
        "asn": as_str,
        "asn_verified": asn_hit,
        "local_asn": f"AS{local_asn}" if local_asn else "",
        "fraud_score": fraud_score,
    }


def _check_provider_targets(
    item: dict[str, Any],
    targets: tuple[tuple[str, str, str], ...],
    timeout: float = 6.0,
    rounds: int = 3,
    min_pass: int = 1,
) -> tuple[list[str], dict[str, str]]:
    proxy_url = item["url"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    ok_names: list[str] = []
    stats: dict[str, str] = {}
    for name, url, mode in targets:
        passed = 0
        for _ in range(rounds):
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            try:
                with opener.open(req, timeout=timeout) as r:
                    if 200 <= r.status < 400:
                        hdr_dd = str(r.headers.get("x-datadome") or "").lower()
                        hdr_cf = str(r.headers.get("cf-mitigated") or "").lower()
                        if hdr_dd or hdr_cf == "challenge":
                            continue
                        body = r.read(65536).decode("utf-8", "replace")
                        body_l = body.lower()
                        if any(m in body_l for m in BLOCK_BODY_MARKERS):
                            continue
                        if mode == "trace":
                            ok = "ip=" in body_l or "loc=" in body_l
                        else:
                            ok = mode in body_l
                        if ok:
                            passed += 1
                            if passed >= min_pass:
                                break
            except Exception:
                pass
        stats[name] = f"{passed}/{rounds}"
        if passed >= min_pass:
            ok_names.append(name)
    return ok_names, stats


def check_ai_connectivity(item: dict[str, Any], timeout: float = 6.0, rounds: int = 3, min_pass: int = 1) -> dict[str, Any]:
    """Verify proxy reaches major AI providers (ChatGPT / Claude / Gemini / Muse).

    Each provider is tested up to `rounds` times and needs `min_pass` passes
    (default 1/3). Any single passing provider is enough to tag the node; no
    requirement to pass all providers.
    """
    ai_ok, ai_stats = _check_provider_targets(item, AI_CHECK_TARGETS, timeout, rounds, min_pass)
    return {**item, "ai_ok": ai_ok, "ai_stats": ai_stats}


def check_infra_connectivity(item: dict[str, Any], timeout: float = 8.0, rounds: int = 2, min_pass: int = 1) -> dict[str, Any]:
    """Verify common infrastructure endpoints (AWS / Cloudflare)."""
    infra_ok, infra_stats = _check_provider_targets(item, INFRA_CHECK_TARGETS, timeout, rounds, min_pass)
    return {**item, "infra_ok": infra_ok, "infra_stats": infra_stats}


def classify_github_signup(status: int, body: str) -> tuple[bool, str, str]:
    """判断 GitHub 注册页响应：ok / blocked / challenge / no_markup / http_xxx。"""
    low = (body or "").lower()
    if any(m in low for m in GITHUB_HARD_BLOCK_MARKERS):
        return False, "blocked", "datadome hard block"
    has_challenge = any(m in low for m in GITHUB_CHALLENGE_MARKERS)
    is_signup_page = "create your account" in low or (
        "create account" in low
        and "password" in low
        and ("user_email" in low or "username" in low)
    )
    if status == 200 and is_signup_page and not has_challenge:
        return True, "ok", ""
    if has_challenge:
        return False, "challenge", "datadome challenge"
    if status == 200:
        return False, "no_markup", "HTTP 200 without GitHub signup form"
    return False, f"http_{status}", f"HTTP {status}"


def check_github_signup(
    item: dict[str, Any],
    timeout: float = 12.0,
    rounds: int = 2,
    allow_challenge: bool = False,
) -> dict[str, Any]:
    """经代理请求 https://github.com/signup，检查是否能打开注册表单（而非被硬拦截/挑战）。"""
    proxy_url = item["url"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    out: dict[str, Any] = {
        **item,
        "github_ok": False,
        "github_status": "error",
        "github_http": 0,
        "github_latency_ms": 0,
        "github_reason": "not tested",
    }
    for _ in range(max(1, rounds)):
        req = urllib.request.Request(GITHUB_SIGNUP_URL, headers=GITHUB_HEADERS)
        started = time.monotonic()
        status = 0
        body = ""
        err = ""
        try:
            with opener.open(req, timeout=timeout) as r:
                status = int(getattr(r, "status", 0) or 0)
                body = r.read(131072).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status = int(exc.code or 0)
            try:
                body = exc.read(131072).decode("utf-8", "replace")
            except Exception:
                body = ""
        except Exception as exc:  # noqa: BLE001 - keep checking other candidates
            err = f"{type(exc).__name__}: {exc}"[:160]
        latency_ms = int((time.monotonic() - started) * 1000)
        if err:
            out.update(
                github_ok=False,
                github_status="error",
                github_http=0,
                github_latency_ms=latency_ms,
                github_reason=err,
            )
            continue
        ok, gstatus, reason = classify_github_signup(status, body)
        if gstatus == "challenge" and allow_challenge:
            ok, reason = True, "datadome challenge allowed"
        out.update(
            github_ok=bool(ok),
            github_status=gstatus,
            github_http=status,
            github_latency_ms=latency_ms,
            github_reason=reason,
        )
        if ok:
            return out
    return out


def classify_microsoft_signup(status: int, body: str) -> tuple[bool, str, str]:
    """判断 Outlook/微软注册页：没有硬拦截、没有人机验证且是注册界面就通过。"""
    low = (body or "").lower()
    if any(m in low for m in MICROSOFT_HARD_BLOCK_MARKERS):
        return False, "blocked", "microsoft hard block"
    if any(m in low for m in MICROSOFT_HUMAN_MARKERS):
        return False, "challenge", "microsoft human verification"
    is_signup_page = any(m in low for m in MICROSOFT_SIGNUP_MARKERS)
    if status == 200 and is_signup_page:
        return True, "ok", ""
    if status == 200:
        return False, "no_markup", "HTTP 200 without Microsoft signup form"
    return False, f"http_{status}", f"HTTP {status}"


def check_microsoft_signup(
    item: dict[str, Any],
    timeout: float = 12.0,
    rounds: int = 2,
) -> dict[str, Any]:
    """经代理请求 https://signup.live.com/signup，没有人机验证即通过。"""
    proxy_url = item["url"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    out: dict[str, Any] = {
        **item,
        "microsoft_ok": False,
        "microsoft_status": "error",
        "microsoft_http": 0,
        "microsoft_latency_ms": 0,
        "microsoft_reason": "not tested",
    }
    for _ in range(max(1, rounds)):
        req = urllib.request.Request(MICROSOFT_SIGNUP_URL, headers=MICROSOFT_HEADERS)
        started = time.monotonic()
        status = 0
        body = ""
        err = ""
        try:
            with opener.open(req, timeout=timeout) as r:
                status = int(getattr(r, "status", 0) or 0)
                body = r.read(262144).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status = int(exc.code or 0)
            try:
                body = exc.read(262144).decode("utf-8", "replace")
            except Exception:
                body = ""
        except Exception as exc:  # noqa: BLE001 - keep checking other candidates
            err = f"{type(exc).__name__}: {exc}"[:160]
        latency_ms = int((time.monotonic() - started) * 1000)
        if err:
            out.update(
                microsoft_ok=False,
                microsoft_status="error",
                microsoft_http=0,
                microsoft_latency_ms=latency_ms,
                microsoft_reason=err,
            )
            continue
        ok, mstatus, reason = classify_microsoft_signup(status, body)
        out.update(
            microsoft_ok=bool(ok),
            microsoft_status=mstatus,
            microsoft_http=status,
            microsoft_latency_ms=latency_ms,
            microsoft_reason=reason,
        )
        if ok:
            return out
    return out


def push_to_tester(qualified: list[dict[str, Any]], chunk_size: int = 5) -> tuple[int, int]:
    """Push qualified proxies grouped by ip_type and country."""
    base = str(os.environ.get("TESTER_URL") or "").strip().rstrip("/")
    token = str(os.environ.get("TESTER_API_TOKEN") or "").strip()
    if not base or not token:
        print("[skip] TESTER_URL or TESTER_API_TOKEN not set; skipping remote import.")
        return 0, 0
    if not qualified:
        print("[skip] No qualified proxies to push.")
        return 0, 0

    # Group by category (datacenter / residential / isp / mobile) and country,
    # then push each group in small batches.
    groups: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for item in qualified:
        groups[(item["ip_type"], item["country"])].append(item)
    group_order = {"residential": 0, "isp": 1, "mobile": 2, "datacenter": 3, "unknown": 4}
    ordered_keys = sorted(groups, key=lambda k: (group_order.get(k[0], 4), k[1], k[0]))

    total_tested = 0
    total_accepted = 0
    for ip_type, country in ordered_keys:
        group = groups[(ip_type, country)]
        for i in range(0, len(group), chunk_size):
            chunk = group[i : i + chunk_size]
            batch_no = i // chunk_size + 1
            payload = {
                "source": "gh-harvester",
                "checkSticky": True,
                "ipType": ip_type,
                "country": country,
                "proxies": [
                    {
                        "url": item["url"],
                        "label": (
                            f"{item['country']}-{item['ip_type']}-"
                            f"{'gh' if item.get('github_qualified') else 'nogh'}-"
                            f"{'+'.join(item.get('ai_ok') or []) or 'noai'}-"
                            f"{item['source'].split('/')[0]}"
                        )[:64],
                        "ipType": item["ip_type"],
                        "country": item["country"],
                        "purityScore": item.get("purity_score", 0),
                        "humanScore": item.get("human_score", 0),
                        "combinedScore": item.get("combined_score", 0),
                        "fraudScore": item.get("fraud_score", 0),
                        "aiOk": item.get("ai_ok") or [],
                        "aiStats": item.get("ai_stats") or {},
                        "infraOk": item.get("infra_ok") or [],
                        "infraStats": item.get("infra_stats") or {},
                        "capabilities": item.get("capabilities") or {},
                        "capabilitiesCheckedAt": int(item.get("capabilities_checked_at") or 0),
                        "githubOk": bool(item.get("github_qualified") or item.get("github_ok")),
                        "githubStatus": item.get("github_status", ""),
                        "githubLatencyMs": int(item.get("github_latency_ms") or 0),
                        "microsoftOk": bool(item.get("microsoft_qualified") or item.get("microsoft_ok")),
                        "microsoftStatus": item.get("microsoft_status", ""),
                        "microsoftLatencyMs": int(item.get("microsoft_latency_ms") or 0),
                        "microsoftHttp": int(item.get("microsoft_http") or 0),
                        "microsoftReason": item.get("microsoft_reason", ""),
                        "asn": item.get("asn", ""),
                        "ispName": item.get("isp_name", ""),
                    }
                    for item in chunk
                ],
            }
            req = urllib.request.Request(
                f"{base}/api/import",
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "User-Agent": "proxy-harvester/1.0",
                },
                method="POST",
            )
            tag = f"{ip_type}/{country} batch {batch_no}"
            try:
                with urllib.request.urlopen(req, timeout=90) as r:
                    res = json.loads(r.read().decode("utf-8", "replace"))
                tested = int(res.get("total") or 0)
                accepted = int(res.get("accepted") or 0)
                total_tested += tested
                total_accepted += accepted
                print(f"[push] {tag}: HTTP {r.status} tested={tested} accepted={accepted}")
            except urllib.error.HTTPError as exc:
                print(f"[push] {tag}: HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')[:200]}", file=sys.stderr)
            except Exception as exc:
                print(f"[push] {tag}: error: {exc}", file=sys.stderr)
    print(f"[push] TOTAL: tested={total_tested} accepted={total_accepted}")


def main() -> int:
    min_purity = int(os.environ.get("MIN_PURITY_SCORE") or "55")
    min_dc_purity = int(os.environ.get("MIN_DATACENTER_PURITY") or "60")
    max_dc_latency_ms = int(os.environ.get("MAX_DC_LATENCY_MS") or "3000")
    max_push = int(os.environ.get("MAX_PUSH") or "50")
    push_batch_size = int(os.environ.get("PUSH_BATCH_SIZE") or "5")
    max_total = int(os.environ.get("MAX_CANDIDATES") or "100000")
    probe_workers = int(os.environ.get("PROBE_WORKERS") or "64")
    ai_workers = int(os.environ.get("AI_WORKERS") or "24")
    per_source_limit = int(os.environ.get("PER_SOURCE_LIMIT") or "0")
    probe_timeout = float(os.environ.get("PROBE_TIMEOUT") or "6")

    asn_set = load_residential_asns()
    asn_table = load_ip2asn() if os.environ.get("USE_IP2ASN", "1") != "0" else Ip2AsnTable()
    print(f"[init] Loaded {len(asn_set)} verified residential ASNs, {len(asn_table)} ip2asn IPv4 ranges")

    max_ports_per_ip = int(os.environ.get("MAX_PORTS_PER_IP") or "5")
    source_workers = int(os.environ.get("SOURCE_WORKERS") or "24")
    source_timeout = float(os.environ.get("SOURCE_TIMEOUT") or "10")
    preferred_raw = os.environ.get("PREFERRED_COUNTRIES") or "SG,JP,US,GB,NZ"
    secondary_raw = os.environ.get("SECONDARY_COUNTRIES") or (
        "DE,FR,IT,ES,NL,IE,CH,SE,NO,DK,FI,AT,BE,PL,CZ,PT,HU,RO,BG,HR,SK,SI,"
        "LT,LV,EE,IS,LI,LU,MT,CY,GR,AU,CA,KR,TW,IN,BR,MX,AE,IL"
    )
    preferred_countries = tuple(c.strip().upper() for c in preferred_raw.split(",") if c.strip())
    secondary_countries = tuple(c.strip().upper() for c in secondary_raw.split(",") if c.strip())
    candidates = gather_candidates(
        per_source_limit=per_source_limit,
        max_total=max_total,
        max_ports_per_ip=max_ports_per_ip,
        source_workers=source_workers,
        source_timeout=source_timeout,
        asn_lookup=asn_table,
        preferred_countries=preferred_countries,
        secondary_countries=secondary_countries,
    )
    print(f"[init] Testing {len(candidates)} candidate proxies...")

    external_mode = str(os.environ.get("EXTERNAL_SCREEN") or "proxyscrape").strip().lower()
    external_enabled = external_mode not in ("0", "off", "none", "false") and bool(candidates)
    ext_max = int(os.environ.get("EXTERNAL_SCREEN_MAX") or "4000")
    ext_timeout_ms = int(os.environ.get("EXTERNAL_SCREEN_TIMEOUT_MS") or "12000")
    ext_protocols = tuple(
        p.strip().lower()
        for p in str(os.environ.get("EXTERNAL_SCREEN_PROTOCOLS") or "http,https").split(",")
        if p.strip()
    )
    if not candidates:
        print("[probe] No candidates from sources")
        return 0

    worker_urls = probe_worker_urls()
    worker_token = str(os.environ.get("PROBE_TOKEN") or os.environ.get("TESTER_API_TOKEN") or "").strip()
    worker_batch = int(os.environ.get("WORKER_PROBE_BATCH") or "12")
    worker_request_workers = int(os.environ.get("WORKER_REQUEST_WORKERS") or "32")
    worker_timeout_ms = int(os.environ.get("WORKER_PROBE_TIMEOUT_MS") or "5000")
    worker_request_timeout = float(os.environ.get("WORKER_REQUEST_TIMEOUT") or "25")

    github_workers = int(os.environ.get("GITHUB_WORKERS") or "16")
    github_rounds = int(os.environ.get("GITHUB_CHECK_ROUNDS") or "2")
    microsoft_workers = int(os.environ.get("MICROSOFT_WORKERS") or "16")
    microsoft_rounds = int(os.environ.get("MICROSOFT_CHECK_ROUNDS") or "2")
    github_allow_challenge = os.environ.get("GITHUB_ALLOW_CHALLENGE", "0") == "1"
    max_github_latency_ms = int(os.environ.get("MAX_GITHUB_LATENCY_MS") or "4000")
    min_human_score = int(os.environ.get("MIN_HUMAN_SCORE") or "60")
    min_github_combined = int(os.environ.get("MIN_GITHUB_COMBINED") or "66")
    ai_rounds = int(os.environ.get("AI_CHECK_ROUNDS") or "3")
    ai_min_pass = int(os.environ.get("AI_CHECK_MIN_PASS") or "1")
    infra_workers = int(os.environ.get("INFRA_WORKERS") or "16")
    infra_rounds = int(os.environ.get("INFRA_CHECK_ROUNDS") or "2")
    infra_min_pass = int(os.environ.get("INFRA_CHECK_MIN_PASS") or "1")
    human_workers = int(os.environ.get("HUMAN_INTEL_WORKERS") or "4")
    use_human_intel = os.environ.get("USE_HUMAN_INTEL", "1") != "0"

    tier_rank = {"residential": 0, "isp": 1, "mobile": 2, "datacenter": 3, "unknown": 4}
    stats = {
        "alive_raw": 0,
        "alive_unique": 0,
        "pre_qualified": 0,
        "ai_candidates": 0,
        "ai_qualified": 0,
    }
    seen_exit: set[str] = set()
    qualified_pool: list[dict[str, Any]] = []
    state_lock = threading.Lock()
    batch_no = 0
    downstream_workers = max(1, int(os.environ.get("DOWNSTREAM_WORKERS") or "2"))
    alive_chunk = max(1, int(os.environ.get("ALIVE_CHUNK") or "100"))
    fill_timeout = float(os.environ.get("DOWNSTREAM_FILL_TIMEOUT") or "0.5")
    ip_api_min_interval = float(os.environ.get("IP_API_MIN_INTERVAL") or "0")
    provider_workers = max(1, min(64, ai_workers + infra_workers + github_workers + microsoft_workers))
    provider_ex = concurrent.futures.ThreadPoolExecutor(max_workers=provider_workers)
    alive_q: "queue.Queue[dict[str, Any]]" = queue.Queue()
    stop_downstream = threading.Event()
    push_batch_size = max(1, push_batch_size)
    push_fill_timeout = float(os.environ.get("PUSH_FILL_TIMEOUT") or "0.5")
    push_q: "queue.Queue[dict[str, Any]]" = queue.Queue()
    stop_push = threading.Event()
    pushed_exit_ips: set[str] = set()
    pushed_items: list[dict[str, Any]] = []
    push_tested = 0
    push_accepted = 0
    intel_lock = threading.Lock()
    last_intel = [0.0]

    def rate_limited_intel(ips: list[str]) -> dict[str, dict[str, Any]]:
        if ip_api_min_interval > 0:
            with intel_lock:
                wait = ip_api_min_interval - (time.monotonic() - last_intel[0])
                if wait > 0:
                    time.sleep(wait)
                last_intel[0] = time.monotonic()
        return batch_ip_intel(ips)

    def process_chunk(chunk: list[dict[str, Any]]) -> None:
        nonlocal batch_no
        if not chunk:
            return
        exit_ips = list(dict.fromkeys(r["exit_ip"] for r in chunk))
        intel_map = rate_limited_intel(exit_ips)
        human_map = fetch_human_intel(exit_ips, workers=human_workers) if use_human_intel else {}
        enriched = [
            classify(r, intel_map.get(r["exit_ip"]), asn_set, asn_table, human_map.get(r["exit_ip"]))
            for r in chunk
        ]
        enriched.sort(key=lambda x: (tier_rank.get(x["ip_type"], 4), -x["purity_score"], x["latency_ms"]))
        pre_qualified = [
            x for x in enriched
            if x["purity_score"] >= min_purity
            and (
                (
                    x["ip_type"] == "datacenter"
                    and x["purity_score"] >= min_dc_purity
                    and x["latency_ms"] <= max_dc_latency_ms
                    and x.get("combined_score", 0) >= 66
                )
                or (x["ip_type"] != "datacenter" and x.get("combined_score", 0) > 65)
            )
        ]
        with state_lock:
            batch_no += 1
            my_batch = batch_no
            stats["pre_qualified"] += len(pre_qualified)
        if not pre_qualified:
            print(
                f"[batch {my_batch}] alive=+{len(chunk)} pre=+0 (pre={stats['pre_qualified']})",
                flush=True,
            )
            return
        ai_candidates = [x for x in pre_qualified if x["country"] not in AI_BLOCKED_COUNTRIES]
        with state_lock:
            stats["ai_candidates"] += len(ai_candidates)
        ai_urls = {x["url"] for x in ai_candidates}
        futures: dict[concurrent.futures.Future, tuple[int, str]] = {}
        for idx, item in enumerate(pre_qualified):
            if item["url"] in ai_urls:
                futures[provider_ex.submit(
                    check_ai_connectivity, item, rounds=ai_rounds, min_pass=ai_min_pass
                )] = (idx, "ai")
            futures[provider_ex.submit(
                check_infra_connectivity, item, rounds=infra_rounds, min_pass=infra_min_pass
            )] = (idx, "infra")
            futures[provider_ex.submit(
                check_github_signup, item, rounds=github_rounds, allow_challenge=github_allow_challenge
            )] = (idx, "gh")
            futures[provider_ex.submit(
                check_microsoft_signup, item, rounds=microsoft_rounds
            )] = (idx, "ms")
        res_by_idx: list[dict[str, Any]] = [{} for _ in pre_qualified]
        for fut in concurrent.futures.as_completed(futures):
            idx, kind = futures[fut]
            try:
                res = fut.result()
            except Exception:  # noqa: BLE001 - one failed check must not stop the batch
                res = None
            res_by_idx[idx][kind] = res
        added = 0
        new_qualified: list[dict[str, Any]] = []
        for item, res in zip(pre_qualified, res_by_idx):
            merged = dict(item)
            ai_res = res.get("ai") or {}
            merged["ai_ok"] = list(ai_res.get("ai_ok") or [])
            merged["ai_stats"] = dict(ai_res.get("ai_stats") or {})
            infra_res = res.get("infra") or {}
            merged["infra_ok"] = list(infra_res.get("infra_ok") or [])
            merged["infra_stats"] = dict(infra_res.get("infra_stats") or {})
            gh_res = res.get("gh") or {}
            merged["github_ok"] = bool(gh_res.get("github_ok"))
            merged["github_status"] = str(gh_res.get("github_status") or "error")
            merged["github_http"] = int(gh_res.get("github_http") or 0)
            merged["github_latency_ms"] = int(gh_res.get("github_latency_ms") or 0)
            merged["github_reason"] = str(gh_res.get("github_reason") or "")
            ms_res = res.get("ms") or {}
            merged["microsoft_ok"] = bool(ms_res.get("microsoft_ok"))
            merged["microsoft_status"] = str(ms_res.get("microsoft_status") or "error")
            merged["microsoft_http"] = int(ms_res.get("microsoft_http") or 0)
            merged["microsoft_latency_ms"] = int(ms_res.get("microsoft_latency_ms") or 0)
            merged["microsoft_reason"] = str(ms_res.get("microsoft_reason") or "")
            ai_pass = bool(merged["ai_ok"]) and item["country"] not in AI_BLOCKED_COUNTRIES
            infra_pass = bool(merged["infra_ok"])
            gh_pass = (
                bool(merged["github_ok"])
                and merged["latency_ms"] <= max_github_latency_ms
                and merged["purity_score"] >= min_purity
                and merged.get("human_score", 0) >= min_human_score
                and merged.get("combined_score", 0) >= min_github_combined
            )
            capabilities = {name: False for name in ALL_PROVIDER_NAMES}
            for name in merged["ai_ok"]:
                if name in capabilities:
                    capabilities[name] = True
            for name in merged["infra_ok"]:
                if name in capabilities:
                    capabilities[name] = True
            ms_pass = bool(merged["microsoft_ok"])
            capabilities["github"] = bool(gh_pass)
            capabilities["microsoft"] = ms_pass
            merged["capabilities"] = capabilities
            merged["capabilities_checked_at"] = int(time.time())
            merged["ai_qualified"] = bool(ai_pass)
            merged["github_qualified"] = bool(gh_pass)
            merged["microsoft_qualified"] = ms_pass
            merged["infra_qualified"] = bool(infra_pass)
            if ai_pass or gh_pass or ms_pass or infra_pass:
                with state_lock:
                    qualified_pool.append(merged)
                    stats["ai_qualified"] += 1 if ai_pass else 0
                new_qualified.append(merged)
                added += 1
        for item in new_qualified:
            push_q.put(item)
        with state_lock:
            total_q = len(qualified_pool)
            pre_total = stats["pre_qualified"]
        print(
            f"[batch {my_batch}] alive=+{len(chunk)} pre=+{len(pre_qualified)} "
            f"qualified=+{added} (pre={pre_total}, qualified={total_q})",
            flush=True,
        )

    def downstream_worker() -> None:
        while not (stop_downstream.is_set() and alive_q.empty()):
            try:
                first = alive_q.get(timeout=0.2)
            except queue.Empty:
                continue
            chunk = [first]
            deadline = time.monotonic() + fill_timeout
            while len(chunk) < alive_chunk and not stop_downstream.is_set():
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    break
                try:
                    chunk.append(alive_q.get(timeout=min(timeout, 0.2)))
                except queue.Empty:
                    continue
            try:
                process_chunk(chunk)
            except Exception as exc:  # noqa: BLE001 - keep the pipeline alive
                print(f"[warn] downstream chunk failed: {exc}", file=sys.stderr)

    def push_worker() -> None:
        nonlocal push_tested, push_accepted
        while not (stop_push.is_set() and push_q.empty()):
            try:
                first = push_q.get(timeout=0.2)
            except queue.Empty:
                continue
            batch = [first]
            deadline = time.monotonic() + push_fill_timeout
            while len(batch) < push_batch_size and not stop_push.is_set():
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    break
                try:
                    batch.append(push_q.get(timeout=min(timeout, 0.2)))
                except queue.Empty:
                    continue
            to_push: list[dict[str, Any]] = []
            for item in batch:
                ip = item["exit_ip"]
                if ip in pushed_exit_ips or len(pushed_items) >= max_push:
                    continue
                pushed_exit_ips.add(ip)
                pushed_items.append(item)
                to_push.append(item)
            if not to_push:
                continue
            try:
                tested, accepted = push_to_tester(to_push, chunk_size=push_batch_size)
                push_tested += tested
                push_accepted += accepted
            except Exception as exc:  # noqa: BLE001 - keep the pipeline alive
                print(f"[warn] incremental push failed: {exc}", file=sys.stderr)

    downstream_threads = [
        threading.Thread(target=downstream_worker, daemon=True)
        for _ in range(downstream_workers)
    ]
    for t in downstream_threads:
        t.start()
    push_thread = threading.Thread(target=push_worker, daemon=True)
    push_thread.start()

    def on_alive_batch(alive_batch: list[dict[str, Any]]) -> None:
        if not alive_batch:
            return
        with state_lock:
            stats["alive_raw"] += len(alive_batch)
        alive_batch.sort(key=lambda r: r["latency_ms"])
        unique: list[dict[str, Any]] = []
        for res in alive_batch:
            ip = res["exit_ip"]
            if ip in seen_exit:
                continue
            seen_exit.add(ip)
            unique.append(res)
        with state_lock:
            stats["alive_unique"] += len(unique)
        for res in unique:
            alive_q.put(res)

    use_workers = bool(worker_urls and worker_token)
    if worker_urls and not worker_token:
        print("[warn] PROBE_URLS/TESTER_URL set but token missing; using local probe", file=sys.stderr)

    fed_candidates: list[tuple[str, str]] = []
    workers_ok = False
    if use_workers:
        worker_batch = max(1, min(worker_batch, 12))
        worker_request_workers = max(1, min(worker_request_workers, 128))
        worker_timeout_ms = max(1500, min(worker_timeout_ms, 8000))
        probe_ex = concurrent.futures.ThreadPoolExecutor(max_workers=worker_request_workers)
        result_q: "queue.Queue[Any]" = queue.Queue()
        disabled: dict[str, str] = {}
        disabled_lock = threading.Lock()
        probe_cond = threading.Condition()
        probe_stats = {"submitted": 0, "completed": 0, "ok": 0, "error": 0}

        def active_urls() -> list[str]:
            with disabled_lock:
                return [u.rstrip("/") for u in worker_urls if u.rstrip("/") not in disabled]

        def request_batch(base: str, batch: list[tuple[str, str]]) -> list[dict[str, Any]]:
            payload = {
                "proxies": [url for _, url in batch],
                "timeoutMs": worker_timeout_ms,
                "concurrency": 6,
            }
            req = urllib.request.Request(
                f"{base}/api/probe-batch",
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {worker_token}",
                    "Content-Type": "application/json",
                    "User-Agent": "proxy-harvester/1.0",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=worker_request_timeout) as r:
                data = json.loads(r.read(256 * 1024).decode("utf-8", "replace"))
            rows = data.get("results") if isinstance(data, dict) else None
            if not data.get("ok") or not isinstance(rows, list) or len(rows) != len(batch):
                raise ValueError("invalid probe-batch response")
            return rows

        def probe_batch_task(idx: int, batch: list[tuple[str, str]]) -> tuple[list[dict[str, Any]] | None, tuple[str | None, Any]]:
            bases = active_urls()
            if not bases:
                return None, (None, "no probe workers left")
            rows: list[dict[str, Any]] | None = None
            last_exc: Any = None
            attempts = min(3, len(bases))
            base = bases[idx % len(bases)]
            for attempt in range(attempts):
                bases_now = active_urls()
                if not bases_now:
                    break
                base = bases_now[(idx + attempt) % len(bases_now)]
                try:
                    rows = request_batch(base, batch)
                    break
                except urllib.error.HTTPError as exc:
                    last_exc = exc
                    if exc.code in (401, 403, 404, 405, 501):
                        with disabled_lock:
                            disabled[base] = f"HTTP {exc.code}"
                        continue
                    if exc.code in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
                        time.sleep(0.5)
                        continue
                    break
                except Exception as exc:  # noqa: BLE001 - keep other batches running
                    last_exc = exc
                    if attempt + 1 < attempts:
                        time.sleep(0.3)
                        continue
                    break
            if rows is None:
                return None, (base, last_exc)
            return rows, (None, None)

        def probe_consumer() -> None:
            while True:
                item = result_q.get()
                if item is None:
                    break
                batch, fut = item
                try:
                    rows, fail_info = fut.result()
                except Exception as exc:  # noqa: BLE001
                    rows = None
                    fail_info = (None, exc)
                if rows is None:
                    base, exc = fail_info
                    with probe_cond:
                        probe_stats["error"] += 1
                        probe_stats["completed"] += 1
                        probe_cond.notify_all()
                    print(f"[warn] worker probe batch failed ({base}): {exc}", file=sys.stderr)
                    continue
                alive_rows: list[dict[str, Any]] = []
                for (source, url), row in zip(batch, rows):
                    if not isinstance(row, dict) or not row.get("ok"):
                        continue
                    ip = str(row.get("exitIp") or "").strip()
                    if not ip:
                        continue
                    try:
                        latency = int(row.get("latencyMs") or 0)
                    except (TypeError, ValueError):
                        latency = 0
                    alive_rows.append(
                        {
                            "source": source,
                            "url": url,
                            "exit_ip": ip,
                            "country": str(row.get("country") or "XX").upper(),
                            "latency_ms": latency,
                        }
                    )
                with probe_cond:
                    probe_stats["ok"] += 1
                    probe_stats["completed"] += 1
                    probe_cond.notify_all()
                if alive_rows:
                    on_alive_batch(alive_rows)

        consumer_thread = threading.Thread(target=probe_consumer, daemon=True)
        consumer_thread.start()
        feed_buffer: list[tuple[str, str]] = []

        def submit_probe_batch(batch: list[tuple[str, str]]) -> None:
            idx = probe_stats["submitted"]
            probe_stats["submitted"] += 1
            fut = probe_ex.submit(probe_batch_task, idx, batch)
            fut.add_done_callback(lambda f, b=batch: result_q.put((b, f)))

        def feed_candidates(cand_chunk: list[tuple[str, str]]) -> None:
            if not cand_chunk:
                return
            fed_candidates.extend(cand_chunk)
            feed_buffer.extend(cand_chunk)
            while len(feed_buffer) >= worker_batch:
                batch = feed_buffer[:worker_batch]
                del feed_buffer[:worker_batch]
                submit_probe_batch(batch)

        if external_enabled:
            print(
                f"[external] Streaming {len(candidates)} candidates via ProxyScrape into probe "
                f"(max {ext_max}/session, timeout {ext_timeout_ms}ms, protocols={','.join(ext_protocols)})...",
                flush=True,
            )
            fed_urls: set[str] = set()

            def screen_on_chunk(kept_chunk: list[tuple[str, str]]) -> None:
                fresh: list[tuple[str, str]] = []
                for source, url in kept_chunk:
                    if url in fed_urls:
                        continue
                    fed_urls.add(url)
                    fresh.append((source, url))
                feed_candidates(fresh)

            try:
                screened = screen_with_proxyscrape(
                    candidates,
                    max_per_session=ext_max,
                    timeout_ms=ext_timeout_ms,
                    protocols=ext_protocols,
                    on_chunk=screen_on_chunk,
                )
            except Exception as exc:  # noqa: BLE001 - keep harvest running on external outage
                print(f"[warn] external screen failed: {exc}; probing remaining candidates", file=sys.stderr)
                screened = None
            if screened is not None:
                print(f"[external] Kept {len(screened)}/{len(candidates)} candidates after external liveness screening")
            else:
                print("[external] External screening unavailable; probing remaining candidates")
                rest = [c for c in candidates if c[1] not in fed_urls]
                for _source, url in rest:
                    fed_urls.add(url)
                feed_candidates(rest)
        else:
            feed_candidates(candidates)
        if feed_buffer:
            submit_probe_batch(list(feed_buffer))
            feed_buffer.clear()
        with probe_cond:
            while probe_stats["completed"] < probe_stats["submitted"]:
                probe_cond.wait(timeout=0.5)
        result_q.put(None)
        consumer_thread.join()
        probe_ex.shutdown(wait=True)
        if disabled:
            print(f"[warn] disabled probe workers: {disabled}", file=sys.stderr)
        if probe_stats["ok"] == 0 and probe_stats["error"] > 0:
            print("[warn] all worker probe batches failed; falling back to local probe", file=sys.stderr)
        else:
            workers_ok = True
            print(
                f"[probe] workers={len(active_urls())}/{len(worker_urls)} batches={probe_stats['ok']} ok, "
                f"{probe_stats['error']} failed (batch={worker_batch}, requests={worker_request_workers}, "
                f"timeout={worker_timeout_ms}ms)"
            )
    else:
        screened_candidates: list[tuple[str, str]] = []
        if external_enabled:
            print(
                f"[external] Screening {len(candidates)} candidates via ProxyScrape "
                f"(max {ext_max}/session, timeout {ext_timeout_ms}ms, protocols={','.join(ext_protocols)})...",
                flush=True,
            )
            try:
                screened = screen_with_proxyscrape(
                    candidates,
                    max_per_session=ext_max,
                    timeout_ms=ext_timeout_ms,
                    protocols=ext_protocols,
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[warn] external screen failed: {exc}; using all candidates", file=sys.stderr)
                screened = None
            if screened is not None:
                print(f"[external] Kept {len(screened)}/{len(candidates)} candidates after external liveness screening")
                screened_candidates = screened
            else:
                print("[external] External screening unavailable; continuing with local probe")
                screened_candidates = candidates
        else:
            screened_candidates = candidates
        candidates = screened_candidates

    if use_workers and not workers_ok:
        local_probe_stream(
            fed_candidates,
            on_alive_batch,
            probe_workers=probe_workers,
            timeout=probe_timeout,
            buffer_size=50,
        )
    elif not use_workers:
        if not candidates:
            print("[probe] No candidates after external screening")
            stop_downstream.set()
            for t in downstream_threads:
                t.join()
            stop_push.set()
            push_thread.join()
            provider_ex.shutdown(wait=True)
            return 0
        local_probe_stream(
            candidates,
            on_alive_batch,
            probe_workers=probe_workers,
            timeout=probe_timeout,
            buffer_size=50,
        )
    if use_workers and not fed_candidates:
        print("[probe] No candidates after external screening")
    stop_downstream.set()
    for t in downstream_threads:
        t.join()
    stop_push.set()
    push_thread.join()
    provider_ex.shutdown(wait=True)

    total_candidates = len(fed_candidates) if use_workers else len(candidates)
    print(
        f"[probe] Alive: {stats['alive_unique']}/{total_candidates} "
        f"(deduped from {stats['alive_raw']}, downstream_batches={batch_no})"
    )
    if not qualified_pool:
        print("[filter] No qualified proxies")
        return 0

    qualified_pool.sort(
        key=lambda x: (
            -sum(1 for v in (x.get("capabilities") or {}).values() if v),
            0 if (x.get("github_qualified") or x.get("microsoft_qualified")) else 1,
            -len(x.get("ai_ok") or []),
            tier_rank.get(x["ip_type"], 4),
            -x.get("combined_score", 0),
            x["latency_ms"],
        )
    )
    deduped: list[dict[str, Any]] = []
    seen_final: set[str] = set()
    for item in qualified_pool:
        if item["exit_ip"] in seen_final:
            continue
        seen_final.add(item["exit_ip"])
        deduped.append(item)
    qualified = deduped[:max_push]
    gh_count = sum(1 for x in qualified if x.get("github_qualified"))
    ms_count = sum(1 for x in qualified if x.get("microsoft_qualified"))
    infra_count = sum(1 for x in qualified if x.get("infra_qualified"))
    provider_counts = {
        name: sum(1 for x in qualified if (x.get("capabilities") or {}).get(name))
        for name in ALL_PROVIDER_NAMES
    }
    print(
        f"[filter] Score/region pre-qualified: {stats['pre_qualified']} "
        f"(AI candidates: {stats['ai_candidates']}, AI qualified: {stats['ai_qualified']}); "
        f"[github-check] GitHub qualified: {gh_count}; Microsoft/Outlook qualified: {ms_count}; "
        f"infra(AWS/CF) qualified: {infra_count}; final qualified: {len(qualified)}/{stats['pre_qualified']}; "
        f"pushed incrementally: {len(pushed_items)}; capabilities={provider_counts} (showing top 20):"
    )
    for item in qualified[:20]:
        caps = item.get("capabilities") or {}
        cap_names = [name for name in ALL_PROVIDER_NAMES if caps.get(name)]
        print(
            f"  {item['country']} | {item['ip_type']:11s} | gh={item.get('github_status', '?'):9s} "
            f"{item.get('github_latency_ms', 0):4d}ms | caps={','.join(cap_names) or '-':24s} | "
            f"purity={item['purity_score']:3d} | human={item.get('human_score', 0):3d} | "
            f"comb={item.get('combined_score', 0):3d} | {item['latency_ms']:4d}ms | {item['source']}"
        )

    print(f"[push] Incremental total: pushed={len(pushed_items)} tested={push_tested} accepted={push_accepted}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
