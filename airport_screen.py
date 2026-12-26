#!/usr/bin/env python3
"""
Unified Airport Subscription Screener (AppVeyor CI, zero GitHub Actions).
1. Fetches nodes from AGGREGATOR_URL + crawled sources from proxy-source-crawler/data/airport_subs.txt
2. Static cleanup & deep dedup by (type, server, port, credential)
3. 500-conc TCP fast filter
4. 200-conc Mihomo real protocol delay probe (<=2000ms)
5. 150-conc AI target screening (ChatGPT / Claude / Gemini)
6. Writes output/alive.yaml & output/alive_ai.yaml
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import datetime
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import yaml

AGGREGATOR_URL = os.environ.get("AGGREGATOR_URL", "https://clash-sub-aggregator.a8515380f3.workers.dev/").strip()
CRAWLER_AIRPORT_LIST = os.environ.get(
    "CRAWLER_AIRPORT_LIST",
    "https://raw.githubusercontent.com/fjwcs64187/proxy-source-crawler/main/data/airport_subs.txt",
).strip()
OUT_DIR = Path(os.environ.get("OUT_DIR", "output"))
OUT_DIR.mkdir(parents=True, exist_ok=True)
TCP_CONCURRENCY = int(os.environ.get("TCP_CONCURRENCY", "500"))
TCP_TIMEOUT = float(os.environ.get("TCP_TIMEOUT", "2.0"))
MIHOMO_CONCURRENCY = int(os.environ.get("MIHOMO_CONCURRENCY", "200"))
MIHOMO_TIMEOUT_MS = int(os.environ.get("MIHOMO_TIMEOUT_MS", "4000"))
MAX_DELAY_MS = int(os.environ.get("MAX_DELAY_MS", "2000"))
PROBE_URL = os.environ.get("PROBE_URL", "http://www.gstatic.com/generate_204")
AI_CONCURRENCY = int(os.environ.get("AI_CONCURRENCY", "150"))
AI_TIMEOUT_MS = int(os.environ.get("AI_TIMEOUT_MS", "5000"))
AI_TARGETS = (
    ("chatgpt", "https://auth.openai.com/log-in"),
    ("claude", "https://claude.ai/login"),
    ("gemini", "https://gemini.google.com/"),
    ("muse", "https://muse.ai/"),
    ("github", "https://github.com/signup"),
    ("microsoft", "https://login.live.com/"),
    ("aws", "https://aws.amazon.com/"),
    ("cloudflare", "https://www.cloudflare.com/"),
)
MIHOMO_BIN = os.environ.get("MIHOMO_BIN", "mihomo")
JUNK_NAME_RE = re.compile(r"剩余|流量|到期|官网|套餐|通知|群|频道|过期|重置|更新订阅|地址|教程", re.I)
BAD_HOSTS = {"", "127.0.0.1", "0.0.0.0", "localhost", "::1"}
ALLOWED_TYPES = {"ss", "vmess", "vless", "trojan", "hysteria2", "socks5", "http"}


def load_sub_urls() -> list[str]:
    urls = [AGGREGATOR_URL] if AGGREGATOR_URL else []
    if CRAWLER_AIRPORT_LIST:
        try:
            req = urllib.request.Request(CRAWLER_AIRPORT_LIST, headers={"User-Agent": "unified-proxy-pool/1.0"})
            with urllib.request.urlopen(req, timeout=15) as r:
                for ln in r.read().decode("utf-8", "replace").splitlines():
                    u = ln.strip()
                    if u.startswith("http") and u not in urls:
                        urls.append(u)
            print(f"[1/4] Loaded {len(urls)} total airport subscription URLs (incl. crawler)", flush=True)
        except Exception as e:
            print(f"[1/4] Crawler list fetch skipped ({e}), using aggregator only", flush=True)
    return urls


def fetch_one_sub(url: str) -> list[dict[str, Any]]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "clash-verge/v2.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read().decode("utf-8", "replace")
    except Exception:
        return []
    try:
        data = yaml.safe_load(raw)
        if isinstance(data, dict) and isinstance(data.get("proxies"), list):
            return [p for p in data["proxies"] if isinstance(p, dict)]
    except Exception:
        proxies = []
        for ln in raw.splitlines():
            s = ln.strip()
            if s.startswith("- {"):
                try:
                    parsed = yaml.safe_load(s[2:])
                    if isinstance(parsed, dict):
                        proxies.append(parsed)
                except Exception:
                    pass
        return proxies
    return []


def fetch_all_raw(urls: list[str]) -> list[dict[str, Any]]:
    t0 = time.time()
    all_p: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for res in ex.map(fetch_one_sub, urls):
            all_p.extend(res)
    print(f"[1/4] Fetched {len(all_p)} raw proxies from {len(urls)} URLs in {time.time() - t0:.2f}s", flush=True)
    return all_p


def clean_and_dedup(proxies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    t0 = time.time()
    seen: set[tuple[str, str, int, str]] = set()
    cleaned: list[dict[str, Any]] = []
    for p in proxies:
        name = str(p.get("name") or "").strip()
        ptype = str(p.get("type") or "").strip().lower()
        server = str(p.get("server") or "").strip().lower()
        try:
            port = int(p.get("port") or 0)
        except Exception:
            continue
        if ptype not in ALLOWED_TYPES or server in BAD_HOSTS or not (1 <= port <= 65535) or JUNK_NAME_RE.search(name):
            continue
        if ptype in ("vmess", "vless") and not p.get("uuid"):
            continue
        if ptype in ("trojan", "ss", "hysteria2") and not p.get("password"):
            continue
        cred = str(p.get("uuid") or p.get("password") or p.get("auth-str") or "")
        key = (ptype, server, port, cred)
        if key in seen:
            continue
        seen.add(key)
        item = dict(p)
        item["_orig_name"] = name or f"{ptype}-{server}:{port}"
        item["name"] = f"n{len(cleaned)}_{ptype}_{port}"
        cleaned.append(item)
    print(f"[2/4] Cleaned & deduped: {len(proxies)} -> {len(cleaned)} in {time.time() - t0:.2f}s", flush=True)
    return cleaned


async def _tcp_one(sem: asyncio.Semaphore, item: dict[str, Any]) -> dict[str, Any] | None:
    async with sem:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(str(item["server"]), int(item["port"])), timeout=TCP_TIMEOUT)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return item
        except Exception:
            return None


async def run_tcp_filter(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    t0 = time.time()
    sem = asyncio.Semaphore(TCP_CONCURRENCY)
    res = await asyncio.gather(*(_tcp_one(sem, it) for it in items))
    alive = [r for r in res if r is not None]
    print(f"[3a/4] TCP fast filter ({TCP_CONCURRENCY} conc): {len(items)} -> {len(alive)} in {time.time() - t0:.2f}s", flush=True)
    return alive


def probe_delay(controller: str, secret: str, name: str, url: str, timeout_ms: int, max_ms: int) -> int | None:
    enc = urllib.parse.quote(name, safe="")
    u = f"http://{controller}/proxies/{enc}/delay?url={urllib.parse.quote(url, safe='')}&timeout={timeout_ms}"
    req = urllib.request.Request(u, headers={"Authorization": f"Bearer {secret}"})
    try:
        with urllib.request.urlopen(req, timeout=(timeout_ms / 1000.0) + 2.0) as r:
            d = int(json.loads(r.read().decode("utf-8", "replace")).get("delay") or 0)
            return d if 0 < d <= max_ms else None
    except Exception:
        return None


def run_mihomo(items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not items:
        return [], []
    t0 = time.time()
    mh_bin = shutil.which(MIHOMO_BIN) or MIHOMO_BIN
    controller, secret = "127.0.0.1:19199", "unified_secret"
    tmp_dir = tempfile.mkdtemp(prefix="mihomo_unified_")
    proc = None
    try:
        cfg = {
            "mode": "direct",
            "log-level": "silent",
            "allow-lan": False,
            "external-controller": controller,
            "secret": secret,
            "proxies": [{k: v for k, v in it.items() if not k.startswith("_")} for it in items],
        }
        cfg_path = os.path.join(tmp_dir, "config.yaml")
        Path(cfg_path).write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
        proc = subprocess.Popen([mh_bin, "-d", tmp_dir, "-f", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        ready = False
        for _ in range(40):
            if proc.poll() is not None:
                err_out = (proc.stderr.read() or b"").decode("utf-8", "replace")[:400]
                print(f"[3b/4] Mihomo exited early (code={proc.returncode}): {err_out}", flush=True)
                break
            try:
                urllib.request.urlopen(urllib.request.Request(f"http://{controller}/version", headers={"Authorization": f"Bearer {secret}"}), timeout=1)
                ready = True
                break
            except Exception:
                time.sleep(0.25)
        if not ready:
            return [], []

        alive: list[tuple[int, str, dict[str, Any]]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=MIHOMO_CONCURRENCY) as ex:
            fmap = {ex.submit(probe_delay, controller, secret, it["name"], PROBE_URL, MIHOMO_TIMEOUT_MS, MAX_DELAY_MS): it for it in items}
            for fut in concurrent.futures.as_completed(fmap):
                it = fmap[fut]
                d = fut.result()
                if d is not None:
                    out = {k: v for k, v in it.items() if not k.startswith("_")}
                    out["name"] = f"{it['_orig_name']} [{d}ms]"
                    alive.append((d, it["name"], out))
        alive.sort(key=lambda x: x[0])
        print(f"[3b/4] Mihomo probe: {len(items)} -> {len(alive)} in {time.time() - t0:.2f}s", flush=True)

        # Stage 3c: AI target screening on top 1000 fastest
        t_ai = time.time()
        top = alive[:1000]
        ai_hits: dict[str, list[str]] = {n: [] for _, n, _ in top}
        for tag, turl in AI_TARGETS:
            with concurrent.futures.ThreadPoolExecutor(max_workers=AI_CONCURRENCY) as ex:
                futs = {ex.submit(probe_delay, controller, secret, n, turl, AI_TIMEOUT_MS, AI_TIMEOUT_MS): n for _, n, _ in top}
                ok_t = 0
                for fut in concurrent.futures.as_completed(futs):
                    if fut.result() is not None:
                        ai_hits[futs[fut]].append(tag)
                        ok_t += 1
                print(f"[3c/4] AI {tag}: {ok_t}/{len(top)}", flush=True)

        ai_only = []
        # Layer 1: Local iplocate MMDB (ip-to-country.mmdb + ip-to-asn.mmdb, zero rate-limit)
        # Layer 2: ip-api.com batch (100/req) refinement for hosting/proxy residential accuracy
        ip_meta: dict[str, str] = {}
        ips = list({str(out.get("server") or "") for _, n, out in top if ai_hits.get(n) and re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", str(out.get("server") or ""))})
        _dc_kw = ("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "hetzner", "ovh", "vultr", "choopa", "linode", "akamai", "cloudflare", "oracle", "alibaba", "aliyun", "tencent", "datacenter", "hosting", "cloud", "vps", "server", "colo", "m247", "leaseweb", "contabo", "scaleway", "datacamp", "cdn77", "zenlayer", "psychz", "cogent")
        try:
            import maxminddb  # type: ignore
            cc_db = maxminddb.open_database("/tmp/ip-to-country.mmdb") if os.path.isfile("/tmp/ip-to-country.mmdb") else None
            asn_db = maxminddb.open_database("/tmp/ip-to-asn.mmdb") if os.path.isfile("/tmp/ip-to-asn.mmdb") else None
            if cc_db or asn_db:
                for ip in ips:
                    cc = "UN"
                    if cc_db:
                        rec = cc_db.get(ip) or {}
                        cc = (rec.get("country_code") or (rec.get("country") or {}).get("iso_code") or "UN").upper()
                    org = ""
                    if asn_db:
                        arec = asn_db.get(ip) or {}
                        org = str(arec.get("name") or arec.get("org") or arec.get("autonomous_system_organization") or "").lower()
                    tier = "dc" if any(k in org for k in _dc_kw) else "res"
                    ip_meta[ip] = f"{cc}-{tier}"
                if cc_db:
                    cc_db.close()
                if asn_db:
                    asn_db.close()
                print(f"[3c/4] iplocate MMDB enriched {len(ip_meta)}/{len(ips)} IPs", flush=True)
        except Exception as exc:
            print(f"[3c/4] iplocate MMDB note: {exc}", flush=True)

        try:
            for i in range(0, len(ips), 100):
                batch = ips[i:i + 100]
                req = urllib.request.Request(
                    "http://ip-api.com/batch?fields=query,countryCode,hosting,proxy,mobile",
                    data=json.dumps([{"query": ip} for ip in batch]).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=15) as r:
                    for row in json.loads(r.read().decode("utf-8", "replace")):
                        q = row.get("query")
                        cc = row.get("countryCode") or (ip_meta.get(q, "UN-dc").split("-")[0] if q else "UN")
                        tier = "res" if (not row.get("hosting") and not row.get("proxy")) else "dc"
                        if q:
                            ip_meta[q] = f"{cc}-{tier}"
        except Exception as exc:
            print(f"[3c/4] IP purity enrich note: {exc}", flush=True)

        for _, n, out in top:
            tags = ai_hits.get(n) or []
            if tags:
                ai_out = dict(out)
                ptag = ip_meta.get(str(out.get("server") or ""), "")
                ptag_str = f" [{ptag}]" if ptag else ""
                ai_out["name"] = f"{out['name']}{ptag_str} [{'+'.join(tags)}]"
                ai_only.append(ai_out)
        print(f"[3c/4] AI screening done: {len(ai_only)} AI-ready nodes in {time.time() - t_ai:.2f}s", flush=True)
        return [x[2] for x in alive], ai_only
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    t_all = time.time()
    urls = load_sub_urls()
    raw = fetch_all_raw(urls)
    cleaned = clean_and_dedup(raw)
    tcp_alive = asyncio.run(run_tcp_filter(cleaned))
    all_alive, ai_alive = run_mihomo(tcp_alive)
    if not all_alive and AGGREGATOR_URL and len(urls) > 1:
        print("[3b/4] Fallback: probing AGGREGATOR_URL nodes only...", flush=True)
        agg_raw = fetch_one_sub(AGGREGATOR_URL)
        agg_clean = clean_and_dedup(agg_raw)
        agg_tcp = asyncio.run(run_tcp_filter(agg_clean))
        all_alive, ai_alive = run_mihomo(agg_tcp)
    (OUT_DIR / "alive.yaml").write_text(yaml.safe_dump({"proxies": all_alive}, allow_unicode=True, sort_keys=False), encoding="utf-8")
    (OUT_DIR / "alive_ai.yaml").write_text(yaml.safe_dump({"proxies": ai_alive}, allow_unicode=True, sort_keys=False), encoding="utf-8")
    print(f"[4/4] Done: alive={len(all_alive)}, ai_alive={len(ai_alive)} in {time.time() - t_all:.2f}s", flush=True)

    # Push screened airport YAML directly to private CF D1 sub-sources-db (zero public GitHub leak!)
    cf_acc = os.environ.get("CF_ACCOUNT_ID", "").strip()
    cf_tok = os.environ.get("CF_API_TOKEN", "").strip()
    cf_db = os.environ.get("CF_D1_DB_ID", "").strip()
    if cf_acc and cf_tok and cf_db and (ai_alive or all_alive):
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        d1_url = f"https://api.cloudflare.com/client/v4/accounts/{cf_acc}/d1/database/{cf_db}/query"
        for key, nodes in (("alive_ai", ai_alive), ("alive_top500", all_alive[:500])):
            if not nodes:
                continue
            y_txt = yaml.safe_dump({"proxies": nodes}, allow_unicode=True, sort_keys=False)
            body = json.dumps({
                "sql": "INSERT OR REPLACE INTO screened_airport_subs (key, node_count, yaml_content, updated_at) VALUES (?, ?, ?, ?)",
                "params": [key, len(nodes), y_txt, now_iso],
            }).encode("utf-8")
            req = urllib.request.Request(d1_url, data=body, headers={"Authorization": f"Bearer {cf_tok}", "Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=25) as r:
                ok = json.loads(r.read().decode("utf-8", "replace")).get("success")
                print(f"[4/4] D1 upsert {key} ({len(nodes)} nodes, {len(y_txt)}B) -> success={ok}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
