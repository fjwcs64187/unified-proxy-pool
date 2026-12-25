#!/usr/bin/env python3
"""
Fast HTTP Proxy Pool Screener (AppVeyor CI, zero external screening services).
1. Fetches crawled HTTP proxy sources from proxy-source-crawler/data/http_proxy_sources.txt
2. Dedupes IP:PORT candidates
3. 500-conc TCP fast filter
4. 100-conc HTTP proxy verification against cloudflare.com/cdn-cgi/trace
5. Writes output/http_proxies.txt
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import os
import re
import time
import urllib.request
from pathlib import Path

CRAWLER_HTTP_LIST = os.environ.get(
    "CRAWLER_HTTP_LIST",
    "https://raw.githubusercontent.com/fjwcs64187/proxy-source-crawler/main/data/http_proxy_sources.txt",
).strip()
OUT_DIR = Path(os.environ.get("OUT_DIR", "output"))
OUT_DIR.mkdir(parents=True, exist_ok=True)
MAX_CANDIDATES = int(os.environ.get("HTTP_MAX_CANDIDATES", "15000"))
TCP_CONCURRENCY = int(os.environ.get("HTTP_TCP_CONCURRENCY", "500"))
HTTP_WORKERS = int(os.environ.get("HTTP_WORKERS", "100"))
IP_PORT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b")


def fetch_sources() -> list[str]:
    urls = []
    try:
        req = urllib.request.Request(CRAWLER_HTTP_LIST, headers={"User-Agent": "unified-proxy-pool/1.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            urls = [ln.strip() for ln in r.read().decode("utf-8", "replace").splitlines() if ln.strip().startswith("http")]
    except Exception as e:
        print(f"[http] crawler list err: {e}", flush=True)
    if not urls:
        urls = [
            "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
            "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        ]
    return urls


def fetch_candidates(urls: list[str]) -> list[tuple[str, int]]:
    seen: set[tuple[str, int]] = set()
    def _get(u: str) -> list[tuple[str, int]]:
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "unified-proxy-pool/1.0"}), timeout=15) as r:
                txt = r.read(2 * 1024 * 1024).decode("utf-8", "replace")
            return [(m.group(1), int(m.group(2))) for m in IP_PORT_RE.finditer(txt) if 1 <= int(m.group(2)) <= 65535]
        except Exception:
            return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for res in ex.map(_get, urls):
            for pair in res:
                seen.add(pair)
                if len(seen) >= MAX_CANDIDATES:
                    break
    return list(seen)[:MAX_CANDIDATES]


async def _tcp_one(sem: asyncio.Semaphore, host: str, port: int) -> tuple[str, int] | None:
    async with sem:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=1.5)
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
            return (host, port)
        except Exception:
            return None


async def tcp_filter(cands: list[tuple[str, int]]) -> list[tuple[str, int]]:
    sem = asyncio.Semaphore(TCP_CONCURRENCY)
    res = await asyncio.gather(*(_tcp_one(sem, h, p) for h, p in cands))
    return [r for r in res if r is not None]


def verify_http_proxy(pair: tuple[str, int]) -> str | None:
    h, p = pair
    proxy_url = f"http://{h}:{p}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    try:
        with opener.open(urllib.request.Request("http://cloudflare.com/cdn-cgi/trace", headers={"User-Agent": "curl/8.0"}), timeout=4) as r:
            body = r.read(1024).decode("utf-8", "replace")
            if "ip=" in body and "loc=" in body:
                return f"{h}:{p}"
    except Exception:
        pass
    return None


def main() -> int:
    t0 = time.time()
    urls = fetch_sources()
    cands = fetch_candidates(urls)
    print(f"[http] Fetched {len(cands)} unique HTTP proxy candidates from {len(urls)} sources", flush=True)
    tcp_ok = asyncio.run(tcp_filter(cands))
    print(f"[http] TCP alive: {len(tcp_ok)} in {time.time() - t0:.2f}s", flush=True)
    verified: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=HTTP_WORKERS) as ex:
        for res in ex.map(verify_http_proxy, tcp_ok[:2500]):
            if res:
                verified.append(res)
    (OUT_DIR / "http_proxies.txt").write_text("\n".join(verified) + ("\n" if verified else ""), encoding="utf-8")
    print(f"[http] Verified live HTTP proxies: {len(verified)} -> output/http_proxies.txt in {time.time() - t0:.2f}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
