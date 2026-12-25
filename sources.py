"""Proxy source catalog for proxy-harvester.

Sources are merged from:

- proxy-harvester original curated list

- proxine/sources.py (HTTP section)

- proxy-scraper-checker/proxy_scraper/sources.py (HTTP family)

- proxy-list/proxyScraper.py (HTTP/HTTPS)

- ProxyScraper/ProxyScraper (http.txt)

- proxy-list daily lists (Vann-Dev/proxy-list http.txt, https.txt)


Duplicate URLs (including jsDelivr mirrors of raw GitHub files) are removed

at import time by dedupe_sources(). Parser names:

  text     - find IPv4:PORT entries in plain text, HTML or JSON-like text

  ndjson   - one JSON object per line (fate0/proxyBEE format)

  stamparm - one JSON array (stamparm/aux format)

  geonode  - proxylist.geonode.com JSON response

  json     - generic JSON list/object with ip/host and port fields

"""

from __future__ import annotations

from dataclasses import dataclass

import re
from urllib.parse import urlparse


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    parser: str = "text"


# (url, parser) pairs. Names are derived from the URL when available.

_RAW_SOURCES: tuple[tuple[str, str], ...] = (





    ("https://raw.githubusercontent.com/arunsakthivel96/proxyBEE/master/proxy.list", "ndjson"),

    ("https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", "text"),




    ("https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/proxies.txt", "text"),

    ("http://pubproxy.com/api/proxy?limit=100&format=txt&type=http", "text"),


    ("https://api.proxyscrape.com/?request=getproxies&proxytype=http&country=all&ssl=all&anonymity=all", "text"),

    ("https://free-proxy-list.net/anonymous-proxy.html", "text"),

    ("https://www.google-proxy.net", "text"),


    ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "text"),



    ("https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt", "text"),

    ("https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt", "text"),


    ("https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt", "text"),

    ("https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxy_files/http_proxies.txt", "text"),


    ("https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/http_proxies.txt", "text"),

    ("https://raw.githubusercontent.com/officialputuid/ProxyForEveryone/main/http/http.txt", "text"),

    ("https://raw.githubusercontent.com/Argh94/Proxy-List/main/HTTP.txt", "text"),

    ("https://raw.githubusercontent.com/mzyui/proxy-list/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/MohammadKobirShah/ProxyScraper-Pro/main/output/proxies_http.txt", "text"),

    ("https://raw.githubusercontent.com/Skillter/ProxyGather/master/proxies/working-proxies-http.txt", "text"),


    ("https://raw.githubusercontent.com/RioMMO/ProxyFree/main/HTTP.txt", "text"),


    ("https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/http.txt", "text"),

    ("https://raw.githubusercontent.com/anutmagang/Free-HighQuality-Proxy-Socks/main/results/http.txt", "text"),


    ("https://raw.githubusercontent.com/Tsprnay/Proxy-lists/master/proxies/http.txt", "text"),


    ("https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_all.txt", "text"),

    ("https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_nossl.txt", "text"),

    ("https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_transparent.txt", "text"),

    ("https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_anonymous.txt", "text"),


    ("https://raw.githubusercontent.com/berkay-digital/Proxy-Scraper/main/proxies.txt", "text"),


    ("https://raw.githubusercontent.com/parserpp/ip_ports/main/proxyinfo.txt", "text"),

    ("https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Unstable/http.txt", "text"),

    ("https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Stable/http.txt", "text"),

    ("https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/MostStable/http.txt", "text"),


    ("https://raw.githubusercontent.com/i-am-unbekannt/BLITZPROXY/main/out-files/http.txt", "text"),

    ("https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt", "text"),

    ("https://raw.githubusercontent.com/themiralay/Proxy-List-World/master/data.txt", "text"),


    ("https://raw.githubusercontent.com/Cheagjihvg/simple-proxylist/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/LoneKingCode/free-proxy-db/main/proxies/http.txt", "text"),

    ("https://raw.githubusercontent.com/LoneKingCode/free-proxy-db/main/proxies/all.txt", "text"),

    ("https://raw.githubusercontent.com/mauricegift/free-proxies/main/files/http.json", "text"),

    ("https://raw.githubusercontent.com/CB-X2-Jun/proxy-lists/main/proxy.txt", "text"),

    ("https://raw.githubusercontent.com/NikolaiT/free-proxy-list/main/proxies/http_working.txt", "text"),

    ("https://raw.githubusercontent.com/parserpp/ip_ports/main/proxy.list", "ndjson"),

    ("https://raw.githubusercontent.com/parserpp/ip_ports/main/proxy.list.out", "ndjson"),

    ("https://raw.githubusercontent.com/watchttvv/free-proxy-list/main/proxy.txt", "text"),

    ("https://gitlab.com/syedusama5556/auto-proxy-list-generator/-/raw/main/proxies/http-tested/google.txt", "text"),

    ("https://gitlab.com/syedusama5556/auto-proxy-list-generator/-/raw/main/proxies/http-tested/twitter.txt", "text"),

    ("https://gitlab.com/syedusama5556/auto-proxy-list-generator/-/raw/main/proxies/http-tested/discord.txt", "text"),

    ("https://gitlab.com/syedusama5556/auto-proxy-list-generator/-/raw/main/proxies/http-tested/facebook.txt", "text"),

    ("https://gitlab.com/syedusama5556/auto-proxy-list-generator/-/raw/main/proxies/http-tested/instagram.txt", "text"),

    ("https://gitlab.com/syedusama5556/auto-proxy-list-generator/-/raw/main/proxies/http-tested/tiktok.txt", "text"),

    ("https://gitlab.com/syedusama5556/auto-proxy-list-generator/-/raw/main/proxies/http-tested/microsoft.txt", "text"),

    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000", "text"),

    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=https&timeout=10000", "text"),

    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=text&protocol=http", "text"),

    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=text&protocol=https", "text"),

    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=3000&country=all&ssl=all&anonymity=all", "text"),

    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=3000&country=all&ssl=yes&anonymity=all", "text"),

    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=https&timeout=3000&country=all&ssl=all&anonymity=all", "text"),

    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=ipport&format=text&timeout=3000&protocol=http&country=all&anonymity=all&ssl=yes", "text"),

    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=ipport&format=text&timeout=3000&protocol=http&country=all&anonymity=all&ssl=all", "text"),

    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=ipport&format=text&timeout=3000&protocol=https&country=all&anonymity=all&ssl=all", "text"),


    ("https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt", "text"),


    ("https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt", "text"),

    ("https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt", "text"),

    ("https://raw.githubusercontent.com/zevtyardt/proxy-list/main/http.txt", "text"),



    ("https://api.openproxylist.xyz/http.txt", "text"),

    ("https://api.openproxylist.xyz/https.txt", "text"),




    ("https://imtaqin.id/api/proxies", "text"),

    ("http://pubproxy.com/api/proxy?limit=20&format=txt", "text"),

    ("https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt", "text"),

    ("https://raw.githubusercontent.com/mmpx12/proxy-list/master/https.txt", "text"),

    ("https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/https.txt", "text"),

    ("https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/https.txt", "text"),

    ("https://raw.githubusercontent.com/SoliSpirit/proxy-list/master/http.txt", "text"),

    ("https://raw.githubusercontent.com/SoliSpirit/proxy-list/master/https.txt", "text"),


    ("https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/http/data.txt", "text"),

    ("https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/https/data.txt", "text"),

    ("https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Stable/https.txt", "text"),

    ("https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/https.txt", "text"),

    ("https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/https.txt", "text"),

    ("https://raw.githubusercontent.com/rix4uni/fresh-proxy-list/main/proxylist.txt", "text"),


    ("https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt", "text"),


    ("https://freshfreeproxylist.wordpress.com", "text"),

    ("https://free-proxy-list.net", "text"),

    ("https://www.sslproxies.org", "text"),

    ("https://us-proxy.org", "text"),

    ("https://webanetlabs.net/publ/24", "text"),

    ("https://www.proxy-list.download/api/v1/get?type=http", "text"),

    ("https://www.proxy-list.download/api/v1/get?type=https", "text"),




    ("https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/http.txt", "text"),


    ("https://fineproxy.org/free-proxies/asia/china", "text"),

    ("https://hproxy.com/api/proxy-list?format=txt&protocol=http", "text"),

    ("https://proxmint.com/api/free-proxies?protocol=http&format=txt", "text"),

    ("https://proxmint.com/api/free-proxies?protocol=https&format=txt", "text"),

    ("https://proxy-scraper.de/http.txt", "text"),




    ("https://proxywing.com/api/free-proxy-list?format=txt&protocol=http&proxy_format=ipport", "text"),

    ("https://proxywing.com/api/free-proxy-list?format=txt&protocol=https&proxy_format=ipport", "text"),

    ("https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/http.txt", "text"),

    ("https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/https.txt", "text"),

    ("https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt", "text"),

    ("https://raw.githubusercontent.com/FusionProxies/free-proxy-list/main/proxies/http.txt", "text"),

    ("https://raw.githubusercontent.com/MADEVAL/free-proxy-list/main/http.txt", "text"),


    ("https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/http.txt", "text"),


    ("https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/http.txt", "text"),

    ("https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/litportnet/free-proxy-list/live/proxies/http.txt", "text"),

    ("https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/proxio-io/proxy-list/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/http.txt", "text"),

    ("https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/https.txt", "text"),

    ("https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/stormsia/proxy-list/main/http.txt", "text"),

    ("https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/http.txt", "text"),

    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=ipport&format=text&timeout=10000", "text"),


    ("https://www.us-proxy.org", "text"),

    ("https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=https&proxy_format=ipport&format=text&timeout=10000", "text"),


    ("https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/https.txt", "text"),

    ("https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/top-trusted.txt", "text"),

    ("https://raw.githubusercontent.com/zloi-user/hideip.me/main/https.txt", "text"),

    ("https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/http_proxies.txt", "text"),

)


# Additional full-list / paginated API sources added on 2026-12-22.
_RAW_SOURCES += (
    ("https://api.proxyscraper.com/v1/http.txt", "text"),
    ("https://api.proxyscraper.com/v1/http.json", "json"),
    ("https://api.proxyscraper.com/v1/socks5.txt", "text"),
    ("https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/all/data.json", "json"),
    ("https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/all.txt", "text"),
    ("https://raw.githubusercontent.com/iplocate/free-proxy-list/main/all-proxies.txt", "text"),
    # Full-list paginated sources: harvest.py walks all pages of these URLs
    # until the API reports no more data (geonode total, litport empty page).
    ("https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=responseTime&sort_type=asc&protocols=http,https", "geonode"),
    ("https://litport.net/api/free-proxy?protocol=http&limit=1000&page=1", "json"),
) + tuple(
    (f"https://proxmint.com/api/free-proxies?protocol=http&sort=latency&page={page}&pageSize=100", "json")
    for page in range(1, 6)
) + (
    ("https://proxmint.com/api/free-proxies?protocol=https&sort=latency&page=1&pageSize=100", "json"),
)


# Source quality tiers used by gather_candidates(). High-quality sources are
# known to be refreshed often and to pass liveness checks at a higher rate
# (monosans, proxifly, ProxyScrape, roosterkid, iplocate, TheSpeedX, ...).
# Every candidate from a high-quality source is added before medium/low ones.
HIGH_QUALITY_SOURCES = frozenset({
    "monosans/proxy-list",
    "proxifly/free-proxy-list",
    "ProxyScrape/free-proxy-list",
    "roosterkid/openproxylist",
    "TheSpeedX/PROXY-List",
    "iplocate/free-proxy-list",
    "litportnet/free-proxy-list",
    "mmpx12/proxy-list",
    "proxylist.geonode.com",
    "Thordata/awesome-free-proxy-list",
    "hproxy-com/free-proxy-list",
    "vmheaven/VMHeaven.io-Free-Proxy-List",
    "sunny9577/proxy-scraper",
    "zloi-user/hideip.me",
    "api.proxyscraper.com",
    "litport.net",
    "proxmint.com",
})

LOW_QUALITY_SOURCES = frozenset({
    "pubproxy.com",
    "free-proxy-list.net",
    "google-proxy.net",
    "sslproxies.org",
    "us-proxy.org",
    "spys.me",
    "webanetlabs.net",
    "fineproxy.org",
    "proxy-scraper.de",
    "freshfreeproxylist.wordpress.com",
    "proxylist-to/proxy-list",
})


def source_tier(name: str) -> int:
    """0 = high quality, 1 = medium, 2 = low quality/limited API page."""
    if name in HIGH_QUALITY_SOURCES:
        return 0
    if name in LOW_QUALITY_SOURCES:
        return 2
    return 1


def canonical_source_url(url: str) -> str:
    """Normalize a source URL so mirrors and trailing slashes dedupe."""
    u = url.strip()
    m = re.match(
        r"^https?://cdn\.jsdelivr\.net/gh/([^/@]+)/([^@]+)@([^/]+)/(.*)$", u
    )
    if m:
        u = f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}/{m.group(4)}"
    p = urlparse(u)
    scheme = p.scheme.lower()
    host = p.netloc.lower().removeprefix("www.")
    path = p.path.rstrip("/")
    query = f"?{p.query}" if p.query else ""
    return f"{scheme}://{host}{path}{query}"


def source_name(url: str) -> str:
    p = urlparse(url)
    host = p.netloc.lower().removeprefix("www.")
    parts = [x for x in p.path.split("/") if x]
    if host == "raw.githubusercontent.com" and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    if host == "gitlab.com" and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return host


def dedupe_sources(raw: list[tuple[str, str]] | tuple[tuple[str, str], ...]) -> list[Source]:
    """Drop duplicate URLs; keep the first parser seen for each URL."""
    seen: set[str] = set()
    out: list[Source] = []
    for url, parser in raw:
        key = canonical_source_url(url)
        if key in seen:
            continue
        seen.add(key)
        out.append(Source(source_name(key), key, parser))
    return out


SOURCES: list[Source] = dedupe_sources(_RAW_SOURCES)
