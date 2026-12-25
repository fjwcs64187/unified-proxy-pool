"""External coarse screening via ProxyScrape's guest online checker.

The checker runs in a browser on checker.proxyscrape.com. Guest sessions are
cookie based and allow up to 5000 in-flight proxies per session. This module
uses the same public guest API:

  POST /api/guest/session
  GET  /api/settings
  POST /api/check
  GET  /api/check/<id>/events   (Server-Sent Events)

Only liveness/protocol/latency are taken from this step. AI, GitHub,
Microsoft/Outlook, AWS and Cloudflare checks stay in GitHub Actions.
"""
from __future__ import annotations

import http.cookiejar
import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable
from urllib.parse import urlparse

BASE_URL = "https://checker.proxyscrape.com"
DEFAULT_JUDGES = [
    "http://judge1.api.proxyscrape.com",
    "http://judge2.api.proxyscrape.com",
    "http://judge3.api.proxyscrape.com",
    "http://judge4.api.proxyscrape.com",
    "http://judge5.api.proxyscrape.com",
]


def _opener() -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)), jar


def _json_request(opener: urllib.request.OpenerDirector, path: str, method: str = "GET", payload: Any = None, timeout: float = 30.0) -> Any:
    data = None
    headers = {"Accept": "application/json", "User-Agent": "proxy-harvester/1.0", "Origin": BASE_URL, "Referer": BASE_URL + "/"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE_URL + path, data=data, headers=headers, method=method)
    with opener.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _new_session(opener: urllib.request.OpenerDirector) -> bool:
    try:
        _json_request(opener, "/api/guest/session", method="POST", payload=None, timeout=20)
        return True
    except Exception:
        return False


def _load_settings(opener: urllib.request.OpenerDirector) -> tuple[int, list[dict[str, Any]]]:
    try:
        data = _json_request(opener, "/api/settings", timeout=20)
        core = data.get("core") or {}
        threads = int(core.get("threads") or 350)
        judges = [
            {"url": j.get("url"), "validate": j.get("validate", ""), "active": True}
            for j in (data.get("judges") or {}).get("items") or []
            if j.get("active") and j.get("url")
        ]
        if not judges:
            judges = [{"url": u, "validate": "", "active": True} for u in DEFAULT_JUDGES]
        return threads, judges
    except Exception:
        return 350, [{"url": u, "validate": "", "active": True} for u in DEFAULT_JUDGES]


def _screen_chunk(
    chunk: list[tuple[str, str]],
    threads: int,
    judges: list[dict[str, Any]],
    timeout_ms: int,
    protocols: list[str],
    stream_timeout: float,
) -> set[tuple[str, int]] | None:
    """Check one chunk with a fresh guest session. None = API failure."""
    opener, _jar = _opener()
    if not _new_session(opener):
        return None
    proxies: list[dict[str, Any]] = []
    index: dict[tuple[str, int], tuple[str, str]] = {}
    for source, url in chunk:
        try:
            p = urlparse(url if "://" in url else "http://" + url)
            host = p.hostname or ""
            port = int(p.port or 0)
        except Exception:
            continue
        if not host or not port:
            continue
        key = (host, port)
        index[key] = (source, url)
        proxies.append({"host": host, "port": port, "auth": "none", "protocol": ""})
    if not proxies:
        return set()
    payload = {
        "proxies": proxies,
        "protocols": protocols,
        "threads": threads,
        "timeout": timeout_ms,
        "retries": 0,
        "judgeUrls": judges,
        "blacklistSources": [],
        "myIP": None,
        "keepAlive": False,
        "captureServer": False,
        "captureTrace": False,
        "localDns": False,
        "captureFullData": False,
        "shuffle": False,
    }
    try:
        started = _json_request(opener, "/api/check", method="POST", payload=payload, timeout=30)
        check_id = str(started.get("id") or "")
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise RuntimeError("ProxyScrape guest session rate limited (429)") from exc
        return None
    except Exception:
        return None
    if not check_id:
        return None

    working: set[tuple[str, int]] = set()
    event = ""
    deadline = time.monotonic() + stream_timeout
    try:
        req = urllib.request.Request(
            f"{BASE_URL}/api/check/{check_id}/events",
            headers={"Accept": "text/event-stream", "User-Agent": "proxy-harvester/1.0", "Referer": BASE_URL + "/"},
        )
        with opener.open(req, timeout=stream_timeout) as r:
            while time.monotonic() < deadline:
                raw = r.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith("event:"):
                    event = line[6:].strip()
                    continue
                if not line.startswith("data:"):
                    continue
                try:
                    data = json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
                if event == "result":
                    proxy = data.get("proxy") or {}
                    key = (str(proxy.get("host") or ""), int(proxy.get("port") or 0))
                    if data.get("status") == "working" and key in index:
                        working.add(key)
                elif event in ("complete", "stopped", "error"):
                    if event == "error":
                        return None
                    break
    except Exception:
        # A stream timeout after results arrived can still be useful. If no
        # results were read, treat it as a failure and fall back locally.
        if not working:
            return None
    return working


def screen_with_proxyscrape(
    candidates: list[tuple[str, str]],
    max_per_session: int = 4500,
    timeout_ms: int = 12000,
    protocols: tuple[str, ...] = ("http", "https"),
    stream_timeout: float = 420.0,
    on_chunk: Callable[[list[tuple[str, str]]], None] | None = None,
) -> list[tuple[str, str]] | None:
    """Return candidates whose proxy passed ProxyScrape's checks.

    Returns None if the external service failed, so the caller can fall back
    to the normal worker/local probe path.
    """
    if not candidates:
        return []
    max_per_session = max(1, min(int(max_per_session), 5000))
    opener, _jar = _opener()
    threads, judges = _load_settings(opener)
    protocols_list = [p.strip().lower() for p in protocols if p and p.strip()]
    if not protocols_list:
        protocols_list = ["http", "https"]

    kept: list[tuple[str, str]] = []
    total = len(candidates)
    for start in range(0, total, max_per_session):
        chunk = candidates[start : start + max_per_session]
        try:
            working = _screen_chunk(chunk, threads, judges, timeout_ms, protocols_list, stream_timeout)
        except Exception as exc:
            print(f"[external] ProxyScrape chunk {start // max_per_session + 1} failed: {exc}")
            return None
        if working is None:
            print(f"[external] ProxyScrape chunk {start // max_per_session + 1} failed; falling back")
            return None
        print(f"[external] ProxyScrape chunk {start // max_per_session + 1}: {len(working)}/{len(chunk)} working", flush=True)
        kept_chunk: list[tuple[str, str]] = []
        for source, url in chunk:
            p = urlparse(url if "://" in url else "http://" + url)
            key = (p.hostname or "", int(p.port or 0))
            if key in working:
                kept_chunk.append((source, url))
        if on_chunk is not None:
            on_chunk(kept_chunk)
        kept.extend(kept_chunk)
    return kept
