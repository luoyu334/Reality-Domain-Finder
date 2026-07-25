#!/usr/bin/env python3
"""V1.1.2 交互式查找适合 Xray REALITY 的 TLS 目标域名。"""

from __future__ import annotations

import argparse
import concurrent.futures
import html
import ipaddress
import json
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import unicodedata
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) RealityDomainFinder/1.0"
PUBLIC_IP_URLS = (
    "https://api.ipify.org",
    "https://ifconfig.co/ip",
    "https://icanhazip.com",
)
RIPE_NETWORK_INFO_URL = (
    "https://stat.ripe.net/data/network-info/data.json?resource={ip}"
)
RIPE_ANNOUNCED_PREFIXES_URL = (
    "https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
)
HE_IP_URL = "https://bgp.he.net/ip/{ip}"
HE_CERT_API_URL = "https://bgp.he.net/certs/api/ip-search?ip={prefix}"
DEFAULT_MAINSTREAM_TLDS = frozenset({"com", "cn", "net", "org"})
CRUX_API_URL = (
    "https://chromeuxreport.googleapis.com/v1/records:queryRecord?key={key}"
)
DEFAULT_TRANCO_RANK_LIMIT = 1_000_000

PROVIDER_OR_DYNAMIC_RE = re.compile(
    r"(?:^|\.)(?:"
    r"synology\.me|myds\.me|quickconnect\.to|myqnapcloud\.com|"
    r"mycloudnas\.com|remotewd\.com|asuscomm\.com|dpdns\.org|"
    r"dynamic\.163data\.com\.cn"
    r")$",
    re.IGNORECASE,
)
SERVICE_LABEL_WORDS = frozenset({
    "admin", "api", "auth", "dev", "imap", "internal", "intranet", "login",
    "mail", "nas", "oa", "pop", "registry", "repo", "smtp", "staging", "test",
    "vpn",
})
SENSITIVE_RE = re.compile(
    r"(?:\.gov(?:\.|$)|bank|payment|police|hospital|rmyy)", re.IGNORECASE
)
QUALITY_PATH_RE = re.compile(
    r"(?:^|[./_-])(?:login|signin|admin|administrator|dashboard|panel|nas|mail|api|swagger)(?:[./_-]|$)",
    re.IGNORECASE,
)
QUALITY_TITLE_RE = re.compile(
    r"(?:login|sign in|administrator|control panel|管理后台|登录|控制面板|nas|mail server|api documentation)",
    re.IGNORECASE,
)
RISK_TITLE_RE = re.compile(r"(?:casino|博彩|成人|porn|torrent|download crack|赌博)", re.IGNORECASE)

# CDN 会把 TLS 握手接到边缘节点，使 REALITY 的 dest 转发离开本机房，
# 因此命中以下任一特征的域名不适合作为 dest。
CDN_HEADER_SIGNS: tuple[tuple[str, str], ...] = (
    ("cf-ray", "Cloudflare"),
    ("cf-cache-status", "Cloudflare"),
    ("cf-apo-via", "Cloudflare"),
    ("x-amz-cf-id", "CloudFront"),
    ("x-amz-cf-pop", "CloudFront"),
    ("x-akamai-request-id", "Akamai"),
    ("akamai-grn", "Akamai"),
    ("x-akamai-transformed", "Akamai"),
    ("x-fastly-request-id", "Fastly"),
    ("x-served-by", "Fastly/Varnish"),
    ("x-swift-savetime", "阿里云 CDN"),
    ("x-swift-cachetime", "阿里云 CDN"),
    ("ali-swift-global-savetime", "阿里云 CDN"),
    ("eagleid", "阿里云 CDN"),
    ("x-nws-log-uuid", "腾讯云 CDN"),
    ("x-daa-tunnel", "腾讯云 CDN"),
    ("x-ws-request-id", "网宿 CDN"),
    ("powered-by-chinacache", "ChinaCache"),
    ("x-hcs-proxy-type", "华为云 CDN"),
    ("x-upyun-request-id", "又拍云"),
    ("x-qiniu-zone", "七牛云"),
    ("x-bdcdn-cache-status", "百度云 CDN"),
    ("x-cdn", "未知 CDN"),
    ("x-cdn-provider", "未知 CDN"),
)
CDN_SERVER_RE = re.compile(
    r"(?:cloudflare|akamaighost|cloudfront|fastly|varnish|chinacache|"
    r"ecacc|yunjiasu|kunlun|bfe/)",
    re.IGNORECASE,
)
CDN_VIA_RE = re.compile(r"(?:cache[.\d-]|cdn|varnish|cloudfront|akamai)", re.IGNORECASE)


def detect_cdn(headers: Any) -> str:
    """Return a CDN vendor name when response headers show edge caching.

    dest 必须由本机房的服务器直接握手；一旦域名接入 CDN，REALITY 转发的
    握手会跑到边缘节点，同机房带来的延迟一致性就完全失效。
    """
    if headers is None:
        return ""
    for header_name, vendor in CDN_HEADER_SIGNS:
        if headers.get(header_name) is not None:
            return vendor
    server_value = headers.get("server") or ""
    server_match = CDN_SERVER_RE.search(server_value)
    if server_match:
        return server_match.group(0)
    via_value = headers.get("via") or ""
    if CDN_VIA_RE.search(via_value):
        return "Via 头显示缓存节点"
    return ""


def configure_output_encoding() -> None:
    """Prefer UTF-8 for Chinese diagnostics while keeping redirected output usable."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


@dataclass(frozen=True)
class Candidate:
    hostname: str
    observed_ips: tuple[str, ...]
    priority: int
    source_prefixes: tuple[str, ...] = ()
    http_status: int | None = None
    page_title: str = ""
    final_url: str = ""
    quality_reason: str = ""
    certificate_days_left: int | None = None
    cdn_vendor: str = ""
    traffic_reason: str = ""
    traffic_rank: int | None = None
    traffic_ok: bool = True


@dataclass(frozen=True)
class TestResult:
    hostname: str
    resolved_ips: tuple[str, ...]
    nearby: bool
    tls13: bool
    verified: bool
    x25519: bool
    h2: bool
    cipher: str
    success: bool
    reason: str
    latency_ms: float | None = None
    stability_attempts: int = 0
    stability_successes: int = 0
    stability_rate: float = 0.0
    latency_median_ms: float | None = None
    latency_average_ms: float | None = None
    latency_max_ms: float | None = None
    latency_jitter_ms: float | None = None
    http_status: int | None = None
    page_title: str = ""
    final_url: str = ""
    quality_reason: str = ""
    certificate_days_left: int | None = None
    cdn_vendor: str = ""
    traffic_reason: str = ""
    traffic_rank: int | None = None
    traffic_ok: bool = True


def request_bytes(url: str, timeout: float, headers: dict[str, str] | None = None) -> bytes:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def request_json(url: str, timeout: float, headers: dict[str, str] | None = None) -> Any:
    return json.loads(request_bytes(url, timeout, headers).decode("utf-8"))


def decode_web_text(payload: bytes, declared_charset: str | None = None) -> str:
    """Decode HTML using its declared charset, with common Chinese fallbacks."""
    encodings: list[str] = []
    if declared_charset:
        encodings.append(declared_charset.lower())
    encodings.extend(("utf-8", "gb18030", "big5"))
    best_text = payload.decode("utf-8", errors="replace")
    best_replacements = best_text.count("\ufffd")
    for encoding in dict.fromkeys(encodings):
        try:
            text = payload.decode(encoding, errors="replace")
        except (LookupError, UnicodeError):
            continue
        replacements = text.count("\ufffd")
        if replacements < best_replacements:
            best_text, best_replacements = text, replacements
            if replacements == 0:
                break
    return best_text


def get_public_ipv4(timeout: float) -> ipaddress.IPv4Address:
    errors: list[str] = []
    for url in PUBLIC_IP_URLS:
        try:
            value = request_bytes(url, timeout).decode("ascii").strip()
            address = ipaddress.ip_address(value)
            if isinstance(address, ipaddress.IPv4Address):
                return address
            errors.append(f"{url}: returned IPv6")
        except Exception as exc:  # Keep fallbacks independent.
            errors.append(f"{url}: {exc}")
    raise RuntimeError("无法获取公网 IPv4：" + "; ".join(errors))


def get_bgp_prefix(address: ipaddress.IPv4Address, timeout: float) -> ipaddress.IPv4Network:
    try:
        data = request_json(RIPE_NETWORK_INFO_URL.format(ip=address), timeout)
        prefix = data.get("data", {}).get("prefix")
        network = ipaddress.ip_network(prefix, strict=False)
        if isinstance(network, ipaddress.IPv4Network) and address in network:
            return network
    except Exception:
        pass

    html = request_bytes(HE_IP_URL.format(ip=address), timeout).decode(
        "utf-8", errors="replace"
    )
    matches = re.findall(r'/net/(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})', html)
    containing: list[ipaddress.IPv4Network] = []
    for value in matches:
        try:
            network = ipaddress.ip_network(value, strict=False)
            if isinstance(network, ipaddress.IPv4Network) and address in network:
                containing.append(network)
        except ValueError:
            continue
    if not containing:
        raise RuntimeError(f"无法确定 {address} 所属的 BGP 前缀")
    return max(containing, key=lambda network: network.prefixlen)


def get_network_metadata(
    address: ipaddress.IPv4Address, timeout: float
) -> tuple[ipaddress.IPv4Network, str, str]:
    """Return current prefix, origin ASN and country code when RIPEstat provides them."""
    data = request_json(RIPE_NETWORK_INFO_URL.format(ip=address), timeout).get("data", {})
    prefix_value = data.get("prefix")
    network = ipaddress.ip_network(prefix_value, strict=False)
    if not isinstance(network, ipaddress.IPv4Network) or address not in network:
        raise RuntimeError("RIPEstat 返回的 IPv4 前缀无效")

    asns = data.get("asns") or []
    asn = ""
    if isinstance(asns, list) and asns:
        asn = f"AS{str(asns[0]).upper().removeprefix('AS')}"
    country = str(data.get("country") or "").upper()
    return network, asn, country


def get_announced_ipv4_prefixes(
    asn: str, timeout: float, current: ipaddress.IPv4Network, limit: int
) -> list[ipaddress.IPv4Network]:
    if not asn:
        raise RuntimeError("未能识别 VPS 所属 ASN，无法使用同 ASN 模式")
    data = request_json(
        RIPE_ANNOUNCED_PREFIXES_URL.format(asn=urllib.parse.quote(asn)), timeout
    ).get("data", {})
    prefixes: list[ipaddress.IPv4Network] = []
    for item in data.get("prefixes") or []:
        value = item.get("prefix") if isinstance(item, dict) else item
        try:
            network = ipaddress.ip_network(value, strict=False)
        except (TypeError, ValueError):
            continue
        if isinstance(network, ipaddress.IPv4Network):
            prefixes.append(network)

    unique = sorted(set(prefixes), key=lambda item: (item != current, item.prefixlen, int(item.network_address)))
    if current not in unique:
        unique.insert(0, current)
    return unique[:limit]


def valid_hostname(value: str) -> str | None:
    value = value.strip().rstrip(".").lower()
    if not value or "*" in value or len(value) > 253:
        return None
    try:
        hostname = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = hostname.split(".")
    if len(labels) < 2:
        return None
    # HE 的证书数据偶尔会返回 IP 字面量，这类目标没有 SNI 意义，直接排除。
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass
    if labels[-1].isdigit():
        return None
    for label in labels:
        if not 1 <= len(label) <= 63:
            return None
        if label.startswith("-") or label.endswith("-"):
            return None
        if not re.fullmatch(r"[a-z0-9-]+", label):
            return None
    return hostname


MULTI_LABEL_SUFFIXES = {
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "co.uk",
    "com.au",
    "co.jp",
}


def registrable_index(hostname: str) -> int:
    """Return the position of the registered-domain label inside the hostname."""
    labels = hostname.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return len(labels) - 3
    return len(labels) - 2


def registrable_label(hostname: str) -> str:
    return hostname.split(".")[registrable_index(hostname)]


def has_service_label(hostname: str) -> bool:
    """Return True when a subdomain label looks like an internal service.

    只检查注册主域名左侧的子域名标签，因此 shanghai-mail.cn、mailbox.com 这类
    正常域名不会被误判，而 mail.example.com、gitlab-api.example.com 会被排除。
    """
    labels = hostname.split(".")
    boundary = registrable_index(hostname)
    if boundary <= 0:
        return False
    for label in labels[:boundary]:
        if label in SERVICE_LABEL_WORDS:
            return True
        if any(part in SERVICE_LABEL_WORDS for part in label.split("-")):
            return True
    return False


def is_numeric_domain(hostname: str) -> bool:
    """Return True when the main registered-domain label contains only digits."""
    return registrable_label(hostname).isdigit()


NUMERIC_FILTER_LABELS = {
    "none": "不过滤数字",
    "pure": "过滤纯数字主域名",
    "any": "完全过滤包含数字的域名",
}


def should_filter_numeric_domain(hostname: str, mode: str) -> bool:
    if mode == "none":
        return False
    if mode == "pure":
        return is_numeric_domain(hostname)
    if mode == "any":
        return any(character.isdigit() for character in hostname)
    raise ValueError(f"未知的数字过滤模式：{mode}")


def parse_tld_list(value: str) -> frozenset[str]:
    tlds: set[str] = set()
    for item in value.split(","):
        tld = item.strip().lower().lstrip(".")
        if not tld:
            continue
        if not re.fullmatch(r"[a-z0-9-]{2,63}", tld):
            raise ValueError(f"无效的顶级域名：{item.strip()}")
        tlds.add(tld)
    if not tlds:
        raise ValueError("主流顶级域名列表不能为空")
    return frozenset(tlds)


def has_allowed_tld(hostname: str, allowed_tlds: frozenset[str]) -> bool:
    return hostname.rsplit(".", 1)[-1] in allowed_tlds


def candidate_priority(
    hostname: str,
    observed_ips: Iterable[str],
    networks: Iterable[ipaddress.IPv4Network],
) -> int:
    labels = hostname.split(".")
    priority = 0
    if hostname.startswith("www."):
        priority += 35
    if len(labels) == 2:
        priority += 25
    elif len(labels) == 3:
        priority += 15
    if hostname.endswith((".com", ".com.cn", ".cn", ".net", ".org.cn")):
        priority += 10
    if hostname.endswith(".edu.cn"):
        priority -= 10
    network_list = tuple(networks)
    for value in observed_ips:
        try:
            if any(ipaddress.ip_address(value) in network for network in network_list):
                priority += 15
                break
        except ValueError:
            continue
    return priority


def fetch_candidates(
    network: ipaddress.IPv4Network,
    timeout: float,
    numeric_filter: str = "pure",
    allowed_tlds: frozenset[str] | None = DEFAULT_MAINSTREAM_TLDS,
) -> list[Candidate]:
    return fetch_candidates_for_networks(
        (network,), timeout, numeric_filter=numeric_filter, allowed_tlds=allowed_tlds
    )


def fetch_candidates_for_networks(
    networks: Iterable[ipaddress.IPv4Network],
    timeout: float,
    numeric_filter: str = "pure",
    allowed_tlds: frozenset[str] | None = DEFAULT_MAINSTREAM_TLDS,
) -> list[Candidate]:
    network_list = tuple(dict.fromkeys(networks))
    if not network_list:
        raise RuntimeError("没有可查询的 BGP 前缀")
    by_hostname: dict[str, dict[str, Any]] = {}
    for network in network_list:
        encoded_prefix = urllib.parse.quote(str(network), safe="")
        referer = f"https://bgp.he.net/net/{network}#_SearchTab"
        data = request_json(
            HE_CERT_API_URL.format(prefix=encoded_prefix),
            timeout,
            headers={"Accept": "application/json", "Referer": referer},
        )
        entries = data.get("entries")
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            observed_ip = str(entry.get("ip", "")).strip()
            hostnames = entry.get("hostnames", [])
            if not isinstance(hostnames, list):
                continue
            for raw_hostname in hostnames:
                hostname = valid_hostname(str(raw_hostname))
                if not hostname:
                    continue
                if PROVIDER_OR_DYNAMIC_RE.search(hostname):
                    continue
                if has_service_label(hostname) or SENSITIVE_RE.search(hostname):
                    continue
                if should_filter_numeric_domain(hostname, numeric_filter):
                    continue
                if allowed_tlds is not None and not has_allowed_tld(hostname, allowed_tlds):
                    continue
                item = by_hostname.setdefault(
                    hostname, {"ips": set(), "prefixes": set()}
                )
                if observed_ip:
                    item["ips"].add(observed_ip)
                item["prefixes"].add(str(network))

    candidates = [
        Candidate(
            hostname=hostname,
            observed_ips=tuple(sorted(item["ips"])),
            priority=candidate_priority(hostname, item["ips"], network_list),
            source_prefixes=tuple(sorted(item["prefixes"])),
        )
        for hostname, item in by_hostname.items()
    ]
    candidates.sort(key=lambda item: (-item.priority, item.hostname))
    return candidates


def load_domain_file(path_value: str) -> list[Candidate]:
    path = Path(path_value).expanduser()
    if not path.exists():
        raise RuntimeError(f"域名列表文件不存在：{path}")
    candidates: dict[str, Candidate] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        hostname = valid_hostname(value.split(":", 1)[0])
        if hostname and hostname not in candidates:
            candidates[hostname] = Candidate(hostname, (), 0, ("custom",))
    return sorted(candidates.values(), key=lambda item: item.hostname)


def load_tranco_ranks(path_value: str) -> dict[str, int]:
    """Load a Tranco CSV (rank,domain) into a domain -> rank mapping."""
    path = Path(path_value).expanduser()
    if not path.exists():
        raise RuntimeError(f"Tranco 列表文件不存在：{path}")
    ranks: dict[str, int] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.strip().split(",")
        if len(parts) < 2:
            continue
        try:
            rank = int(parts[0])
        except ValueError:
            continue
        domain = parts[1].strip().lower().rstrip(".")
        if domain and domain not in ranks:
            ranks[domain] = rank
    if not ranks:
        raise RuntimeError(f"Tranco 列表文件没有可用数据：{path}")
    return ranks


def registrable_domain(hostname: str) -> str:
    """Return the registered domain, e.g. www.example.com.cn -> example.com.cn."""
    labels = hostname.split(".")
    return ".".join(labels[registrable_index(hostname):])


def lookup_tranco_rank(hostname: str, ranks: dict[str, int]) -> int | None:
    """Match the hostname itself first, then fall back to its registered domain."""
    if hostname in ranks:
        return ranks[hostname]
    return ranks.get(registrable_domain(hostname))


def query_crux_popularity(hostname: str, api_key: str, timeout: float) -> bool | None:
    """Return True when CrUX has field data for the origin, False when it does not.

    CrUX 只收录访问量达到阈值的站点，因此查不到基本说明真实访问量过低。
    返回 None 表示查询本身失败（配额、网络等），调用方不应因此淘汰域名。
    """
    url = CRUX_API_URL.format(key=urllib.parse.quote(api_key, safe=""))
    payload = json.dumps({"origin": f"https://{hostname}"}).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            json.loads(response.read().decode("utf-8"))
        return True
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        return None
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return None


def check_traffic_popularity(
    candidate: Candidate,
    crux_key: str,
    tranco_ranks: dict[str, int] | None,
    tranco_max_rank: int,
    timeout: float,
) -> Candidate:
    """Attach real-user-traffic evidence from CrUX and/or a Tranco list."""
    signals: list[str] = []
    rank: int | None = None
    crux_seen: bool | None = None

    if tranco_ranks is not None:
        rank = lookup_tranco_rank(candidate.hostname, tranco_ranks)
        if rank is not None and rank <= tranco_max_rank:
            signals.append(f"Tranco #{rank}")
    if crux_key:
        crux_seen = query_crux_popularity(candidate.hostname, crux_key, timeout)
        if crux_seen:
            signals.append("CrUX 有真实用户数据")

    if signals:
        return replace(
            candidate,
            traffic_reason="、".join(signals),
            traffic_rank=rank,
            traffic_ok=True,
        )
    # 两个数据源都没有失败、且都没有证据，才判定访问量不足。
    inconclusive = (crux_key and crux_seen is None) or (
        not crux_key and tranco_ranks is None
    )
    if inconclusive:
        return replace(
            candidate, traffic_reason="访问量无法判定", traffic_rank=rank, traffic_ok=True
        )
    return replace(
        candidate, traffic_reason="访问量证据不足", traffic_rank=rank, traffic_ok=False
    )


def filter_traffic_candidates(
    candidates: list[Candidate],
    crux_key: str,
    tranco_ranks: dict[str, int] | None,
    tranco_max_rank: int,
    timeout: float,
    max_workers: int,
) -> tuple[list[Candidate], list[Candidate]]:
    if not candidates:
        return [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        checked = list(
            executor.map(
                lambda item: check_traffic_popularity(
                    item, crux_key, tranco_ranks, tranco_max_rank, timeout
                ),
                candidates,
            )
        )
    accepted = [item for item in checked if item.traffic_ok]
    rejected = [item for item in checked if not item.traffic_ok]
    accepted.sort(key=lambda item: (-item.priority, item.hostname))
    return accepted, rejected


def certificate_days_left(hostname: str, timeout: float) -> int | None:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as secure:
                certificate = secure.getpeercert()
        expires = certificate.get("notAfter")
        if not expires:
            return None
        return int((ssl.cert_time_to_seconds(expires) - time.time()) / 86400)
    except (OSError, ssl.SSLError, ValueError):
        return None


def check_web_quality(candidate: Candidate, timeout: float) -> Candidate:
    """Probe the public HTTPS page and attach filtering metadata."""
    url = f"https://{candidate.hostname}/"
    status: int | None = None
    final_url = ""
    title = ""
    reason = ""
    cdn_vendor = ""
    days_left: int | None = None
    try:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
                "Range": "bytes=0-65535",
            },
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(response.status)
            final_url = response.geturl()
            payload = response.read(65536)
            declared_charset = response.headers.get_content_charset()
            body = decode_web_text(payload, declared_charset)
            cdn_vendor = detect_cdn(response.headers)
        title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        title = (
            html.unescape(re.sub(r"\s+", " ", title_match.group(1)).strip())
            .replace("�", "?")[:160]
            if title_match
            else ""
        )
        if not 200 <= status < 400:
            reason = f"HTTP {status}"
        if QUALITY_PATH_RE.search(urllib.parse.urlparse(final_url).path) or QUALITY_TITLE_RE.search(title):
            reason = reason or "疑似登录/管理/接口页面"
        if RISK_TITLE_RE.search(title):
            reason = reason or "页面标题命中高风险关键词"
    except urllib.error.HTTPError as exc:
        status = exc.code
        final_url = exc.geturl()
        cdn_vendor = detect_cdn(getattr(exc, "headers", None))
        reason = f"HTTP {status}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = f"HTTPS 页面不可用：{exc.reason if isinstance(exc, urllib.error.URLError) else exc}"

    # CDN 命中优先于其他原因显示：这类域名无论页面多正常都不能作为 dest。
    if cdn_vendor:
        reason = f"疑似 CDN（{cdn_vendor}）"

    if status is not None and status < 400:
        days_left = certificate_days_left(candidate.hostname, timeout)
    if days_left is not None:
        if days_left < 0:
            reason = reason or "证书已过期"
        elif days_left < 14:
            reason = reason or "证书即将到期"
    return replace(
        candidate,
        http_status=status,
        page_title=title,
        final_url=final_url,
        quality_reason=reason or "公开网页",
        certificate_days_left=days_left,
        cdn_vendor=cdn_vendor,
    )


def filter_quality_candidates(
    candidates: list[Candidate], timeout: float, max_workers: int
) -> tuple[list[Candidate], list[Candidate]]:
    if not candidates:
        return [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        checked = list(executor.map(lambda item: check_web_quality(item, timeout), candidates))

    def is_acceptable(item: Candidate) -> bool:
        # 只保留正常可访问的公开网页；CDN、后台/接口页面和高风险页面在
        # OpenSSL 检测之前就淘汰，避免浪费握手次数。
        if item.cdn_vendor:
            return False
        if item.http_status is None or not 200 <= item.http_status < 400:
            return False
        if item.quality_reason.startswith("疑似"):
            return False
        if "高风险" in item.quality_reason:
            return False
        return True

    accepted: list[Candidate] = []
    rejected: list[Candidate] = []
    for item in checked:
        (accepted if is_acceptable(item) else rejected).append(item)
    accepted.sort(key=lambda item: (-item.priority, item.hostname))
    return accepted, rejected


def resolve_ipv4(hostname: str, timeout: float) -> tuple[str, ...]:
    """Resolve IPv4 addresses, falling back to getaddrinfo when getent fails."""
    if shutil.which("getent"):
        try:
            completed = subprocess.run(
                ["getent", "ahostsv4", hostname],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            addresses = set()
            for line in completed.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                try:
                    address = ipaddress.ip_address(parts[0])
                except ValueError:
                    continue
                if isinstance(address, ipaddress.IPv4Address):
                    addresses.add(str(address))
            if addresses:
                return tuple(sorted(addresses))
        except (subprocess.TimeoutExpired, OSError):
            pass

    # getent 缺失、超时或没有返回可用地址时，退回 Python 自带解析再确认一次。
    try:
        results = socket.getaddrinfo(hostname, 443, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return ()
    return tuple(sorted({item[4][0] for item in results}))


def extract_failure(output: str, returncode: int) -> str:
    checks = (
        (r"alert protocol version", "目标拒绝 TLS 1.3"),
        (r"hostname mismatch", "证书与域名不匹配"),
        (r"certificate verify failed", "证书验证失败"),
        (r"connection refused", "连接被拒绝"),
        (r"no route to host", "没有可用路由"),
        (r"timed? out", "连接超时"),
        (r"Cipher is \(NONE\)", "TLS 握手失败"),
    )
    for pattern, reason in checks:
        if re.search(pattern, output, re.IGNORECASE):
            return reason
    return f"OpenSSL 退出状态为 {returncode}"


def test_candidate(
    candidate: Candidate,
    networks: ipaddress.IPv4Network | Iterable[ipaddress.IPv4Network],
    timeout: float,
    require_nearby: bool,
) -> TestResult:
    hostname = candidate.hostname
    network_list = (
        (networks,)
        if isinstance(networks, ipaddress.IPv4Network)
        else tuple(networks)
    )
    resolved_ips = resolve_ipv4(hostname, timeout)
    nearby = any(
        ipaddress.ip_address(value) in network
        for value in resolved_ips
        for network in network_list
    )
    if not resolved_ips:
        return TestResult(hostname, (), False, False, False, False, False, "", False, "DNS 解析失败")
    if require_nearby and not nearby:
        return TestResult(
            hostname,
            resolved_ips,
            False,
            False,
            False,
            False,
            False,
            "",
            False,
            "DNS 当前已不指向 VPS 所在前缀",
        )

    command = [
        "openssl",
        "s_client",
        "-connect",
        f"{hostname}:443",
        "-servername",
        hostname,
        "-tls1_3",
        "-verify_hostname",
        hostname,
        "-verify_return_error",
        "-alpn",
        "h2",
    ]
    started_at = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            input=b"",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        latency_ms = (time.monotonic() - started_at) * 1000
        return TestResult(
            hostname,
            resolved_ips,
            nearby,
            False,
            False,
            False,
            False,
            "",
            False,
            "OpenSSL 检测超时",
            latency_ms=latency_ms,
        )
    latency_ms = (time.monotonic() - started_at) * 1000

    output = (completed.stdout + completed.stderr).decode("utf-8", errors="replace")
    tls13 = bool(
        re.search(r"(?:New,\s*)?TLSv1\.3|Protocol version:\s*TLSv1\.3", output)
    )
    verified = bool(
        re.search(r"Verification:\s*OK|Verify return code:\s*0\s*\(ok\)", output)
    ) and not bool(re.search(r"hostname mismatch|verification error", output, re.IGNORECASE))
    x25519 = bool(re.search(r"(?:Server|Peer) Temp Key:\s*X25519", output))
    h2 = bool(re.search(r"(?:Negotiated )?ALPN protocol:\s*h2", output, re.IGNORECASE))
    cipher_match = re.search(
        r"(?:Cipher is|Ciphersuite:)\s*(TLS_[A-Z0-9_]+)", output
    )
    cipher = cipher_match.group(1) if cipher_match else ""
    success = tls13 and verified and x25519 and bool(cipher)
    reason = "检测通过" if success else extract_failure(output, completed.returncode)
    return TestResult(
        hostname,
        resolved_ips,
        nearby,
        tls13,
        verified,
        x25519,
        h2,
        cipher,
        success,
        reason,
        latency_ms=latency_ms,
        http_status=candidate.http_status,
        page_title=candidate.page_title,
        final_url=candidate.final_url,
        quality_reason=candidate.quality_reason,
        certificate_days_left=candidate.certificate_days_left,
    )


def evaluate_candidate(
    candidate: Candidate,
    networks: ipaddress.IPv4Network | Iterable[ipaddress.IPv4Network],
    timeout: float,
    require_nearby: bool,
    stability_attempts: int,
) -> TestResult:
    first_result = replace(
        test_candidate(candidate, networks, timeout, require_nearby),
        http_status=candidate.http_status,
        page_title=candidate.page_title,
        final_url=candidate.final_url,
        quality_reason=candidate.quality_reason,
        certificate_days_left=candidate.certificate_days_left,
        cdn_vendor=candidate.cdn_vendor,
        traffic_reason=candidate.traffic_reason,
        traffic_rank=candidate.traffic_rank,
        traffic_ok=candidate.traffic_ok,
    )
    if not first_result.success:
        return first_result

    probe_results = [first_result]
    for _ in range(stability_attempts - 1):
        probe_results.append(
            test_candidate(candidate, networks, timeout, require_nearby)
        )

    successful_results = [result for result in probe_results if result.success]
    successful_latencies = [
        result.latency_ms
        for result in successful_results
        if result.latency_ms is not None
    ]
    success_count = len(successful_results)
    success_rate = success_count / stability_attempts

    if successful_latencies:
        median_ms = statistics.median(successful_latencies)
        average_ms = statistics.mean(successful_latencies)
        maximum_ms = max(successful_latencies)
        jitter_ms = (
            statistics.pstdev(successful_latencies)
            if len(successful_latencies) > 1
            else 0.0
        )
    else:
        median_ms = average_ms = maximum_ms = jitter_ms = None

    reason = "基础条件通过"
    return replace(
        first_result,
        reason=reason,
        stability_attempts=stability_attempts,
        stability_successes=success_count,
        stability_rate=success_rate,
        latency_median_ms=median_ms,
        latency_average_ms=average_ms,
        latency_max_ms=maximum_ms,
        latency_jitter_ms=jitter_ms,
    )


def print_result(result: TestResult) -> None:
    status = "通过" if result.success else "失败"
    flags = (
        f"TLS1.3={'是' if result.tls13 else '否'} "
        f"X25519={'是' if result.x25519 else '否'} "
        f"H2={'是' if result.h2 else '否'} "
        f"证书={'是' if result.verified else '否'} "
        f"邻近={'是' if result.nearby else '否'}"
    )
    if result.stability_attempts:
        flags += (
            f" 握手成功率={result.stability_successes}/{result.stability_attempts}"
            f"({result.stability_rate * 100:.0f}%)"
        )
    if result.latency_median_ms is not None:
        flags += f" 中位延迟={result.latency_median_ms:.0f}ms"
    if result.http_status is not None:
        flags += f" HTTP={result.http_status}"
    if result.cdn_vendor:
        flags += f" CDN={result.cdn_vendor}"
    print(f"[{status}] {result.hostname:<45} {flags}  {result.reason}")


def display_width(value: str) -> int:
    return sum(
        2 if unicodedata.east_asian_width(character) in {"W", "F"} else 1
        for character in value
    )


def pad_display(value: str, width: int, alignment: str = "left") -> str:
    padding = max(0, width - display_width(value))
    if alignment == "right":
        return " " * padding + value
    if alignment == "center":
        left_padding = padding // 2
        return " " * left_padding + value + " " * (padding - left_padding)
    return value + " " * padding


def build_aligned_table(
    headers: tuple[str, ...],
    rows: list[tuple[str, ...]],
    alignments: tuple[str, ...],
) -> list[str]:
    widths = [
        max([display_width(header), *(display_width(row[index]) for row in rows)])
        for index, header in enumerate(headers)
    ]

    def format_row(row: tuple[str, ...], row_alignments: tuple[str, ...]) -> str:
        return "  ".join(
            pad_display(value, widths[index], row_alignments[index])
            for index, value in enumerate(row)
        )

    header_line = format_row(headers, tuple("left" for _ in headers))
    separator_line = "  ".join("-" * width for width in widths)
    data_lines = [format_row(row, alignments) for row in rows]
    return [header_line, separator_line, *data_lines]


def build_recommendation_table(results: list[TestResult]) -> list[str]:
    headers = (
        "序号",
        "域名:端口",
        "H2",
        "握手成功率",
        "中位延迟",
        "加密套件",
    )
    alignments = ("left", "left", "center", "right", "right", "left")
    rows = []
    for index, result in enumerate(results, 1):
        latency = (
            f"{result.latency_median_ms:.0f}ms"
            if result.latency_median_ms is not None
            else "-"
        )
        rows.append(
            (
                str(index),
                f"{result.hostname}:443",
                "是" if result.h2 else "否",
                f"{result.stability_successes}/{result.stability_attempts}",
                latency,
                result.cipher or "-",
            )
        )
    return build_aligned_table(headers, rows, alignments)


def format_milliseconds(value: float | None) -> str:
    return "-" if value is None else f"{value:.1f}"


def write_output(
    path: Path,
    results: list[TestResult],
    public_ip: str,
    prefix: str,
    scope: str = "exact",
    asn: str = "",
    country: str = "",
) -> None:
    headers = (
        "域名:端口",
        "H2",
        "加密套件",
        "握手成功率",
        "中位延迟ms",
        "平均延迟ms",
        "最大延迟ms",
        "延迟波动ms",
        "当前解析IPv4",
        "HTTP",
        "访问量",
        "网页标题",
    )
    alignments = (
        "left",
        "center",
        "left",
        "right",
        "right",
        "right",
        "right",
        "right",
        "left",
        "right",
        "left",
        "left",
    )
    rows = [
        (
            f"{result.hostname}:443",
            "是" if result.h2 else "否",
            result.cipher,
            f"{result.stability_rate * 100:.0f}%",
            format_milliseconds(result.latency_median_ms),
            format_milliseconds(result.latency_average_ms),
            format_milliseconds(result.latency_max_ms),
            format_milliseconds(result.latency_jitter_ms),
            ",".join(result.resolved_ips),
            str(result.http_status or "-"),
            result.traffic_reason or "-",
            result.page_title[:40] or "-",
        )
        for result in results
    ]
    table_lines = build_aligned_table(headers, rows, alignments)
    lines = [
        f"# VPS 公网 IPv4：{public_ip}",
        f"# BGP 前缀：{prefix}",
        f"# 搜索范围：{scope}",
        f"# ASN：{asn or '-'}    国家/地区：{country or '-'}",
        "# 握手成功率与延迟仅供参考，不参与基础入选判断",
        "# 已确认当前 DNS 仍解析到查询前缀内，且未检测到 CDN 特征",
        *table_lines,
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_history(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"format_version": 1, "entries": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"无法读取历史标记文件 {path}：{exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise RuntimeError(f"历史标记文件 {path} 格式无效")
    return data


def save_history(path: Path, history: dict[str, Any]) -> None:
    history["format_version"] = 1
    history["updated_at"] = datetime.now(timezone.utc).isoformat()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(path.name + ".tmp")
    temporary_path.write_text(
        json.dumps(history, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary_path.replace(path)


def mark_checked(
    history: dict[str, Any],
    result: TestResult,
    network: ipaddress.IPv4Network | Iterable[ipaddress.IPv4Network],
    scope: str = "exact",
) -> None:
    networks = (network,) if isinstance(network, ipaddress.IPv4Network) else tuple(network)
    entries = history.setdefault("entries", {})
    entries[result.hostname] = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "prefix": str(networks[0]) if networks else "",
        "prefixes": [str(item) for item in networks],
        "search_scope": scope,
        "success": result.success,
        "tls13": result.tls13,
        "x25519": result.x25519,
        "h2": result.h2,
        "certificate_verified": result.verified,
        "nearby": result.nearby,
        "cipher": result.cipher,
        "resolved_ips": list(result.resolved_ips),
        "reason": result.reason,
        "handshake_attempts": result.stability_attempts,
        "handshake_successes": result.stability_successes,
        "handshake_success_rate": result.stability_rate,
        "latency_median_ms": result.latency_median_ms,
        "latency_average_ms": result.latency_average_ms,
        "latency_max_ms": result.latency_max_ms,
        "latency_jitter_ms": result.latency_jitter_ms,
        "http_status": result.http_status,
        "page_title": result.page_title,
        "final_url": result.final_url,
        "quality_reason": result.quality_reason,
        "certificate_days_left": result.certificate_days_left,
        "cdn_vendor": result.cdn_vendor,
        "traffic_reason": result.traffic_reason,
        "traffic_rank": result.traffic_rank,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="交互式查找邻近 VPS、支持 TLS 1.3/X25519 的 REALITY 目标域名。"
    )
    parser.add_argument("--prefix", help="手动指定 BGP 前缀，例如 203.0.113.0/24")
    parser.add_argument(
        "--scope",
        choices=("exact", "asn", "custom"),
        default="asn",
        help="搜索范围：exact 当前前缀、asn 同 ASN 多前缀、custom 自定义列表；默认 asn",
    )
    parser.add_argument("--domain-file", help="custom 模式使用的域名列表文件，每行一个域名")
    parser.add_argument("--max-prefixes", type=int, default=8, help="同 ASN 模式最多查询的 IPv4 前缀数，默认 8")
    parser.add_argument("--batch-size", type=int, default=10, help="每批并发检测数量，默认 10")
    parser.add_argument(
        "--max-candidates",
        type=int,
        default=500,
        help="本次最多检测的候选数量，默认 500",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="单次请求或检测超时秒数，默认 10")
    parser.add_argument(
        "--handshake-attempts",
        dest="stability_attempts",
        metavar="次数",
        type=int,
        default=5,
        help="每个基础通过域名的总握手检测次数，仅作参考，默认 5",
    )
    parser.add_argument(
        "--allow-off-prefix",
        action="store_true",
        help="允许当前 DNS 已不在 VPS 前缀内的域名继续检测；exact 和 asn 模式默认要求邻近",
    )
    parser.add_argument(
        "--numeric-filter",
        choices=tuple(NUMERIC_FILTER_LABELS),
        default="pure",
        help="数字域名过滤模式：none 不过滤、pure 过滤纯数字、any 过滤任何数字，默认 pure",
    )
    parser.add_argument("--allow-all-tlds", action="store_true", help="关闭主流顶级域名过滤，允许所有顶级域名")
    parser.add_argument("--mainstream-tlds", default="com,cn,net,org", help="允许的主流顶级域名，逗号分隔，默认 com,cn,net,org")
    parser.add_argument("--history-file", default="/var/log/reality-domain-finder/reality-domain-history.json", help="历史标记文件，默认 /var/log/reality-domain-finder/reality-domain-history.json")
    parser.add_argument("--recheck", action="store_true", help="重新验证历史文件中已经标记的域名")
    parser.add_argument("--output", default="/var/log/reality-domain-finder/reality-domains.txt", help="结果文件，默认 /var/log/reality-domain-finder/reality-domains.txt")
    parser.add_argument("--non-interactive", action="store_true", help="跳过交互向导，直接使用参数或默认值")
    parser.add_argument("--skip-quality-check", action="store_true", help="跳过 HTTP 网站质量预检（不推荐）")
    parser.add_argument(
        "--crux-key",
        default="",
        metavar="KEY",
        help="Chrome UX Report API key；提供后会用真实用户数据判断访问量，默认不启用",
    )
    parser.add_argument(
        "--tranco-file",
        default="",
        metavar="PATH",
        help="Tranco 排名 CSV 文件（rank,domain）；提供后会用排名判断访问量，默认不启用",
    )
    parser.add_argument(
        "--tranco-max-rank",
        type=int,
        default=DEFAULT_TRANCO_RANK_LIMIT,
        metavar="N",
        help=f"Tranco 排名不超过该值才算有访问量，默认 {DEFAULT_TRANCO_RANK_LIMIT}",
    )
    return parser.parse_args()


def ask_text(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{prompt}{suffix}：").strip()
    return value or default


def ask_positive_int(prompt: str, default: int) -> int:
    while True:
        value = ask_text(prompt, str(default))
        try:
            number = int(value)
            if number > 0:
                return number
        except ValueError:
            pass
        print("请输入大于 0 的整数。")


def ask_positive_float(prompt: str, default: float) -> float:
    while True:
        value = ask_text(prompt, f"{default:g}")
        try:
            number = float(value)
            if number > 0:
                return number
        except ValueError:
            pass
        print("请输入大于 0 的数字。")


def ask_yes_no(prompt: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        value = input(f"{prompt} [{hint}]：").strip().lower()
        if not value:
            return default
        if value in {"y", "yes", "是", "好", "确认"}:
            return True
        if value in {"n", "no", "否", "不"}:
            return False
        print("请输入 y 或 n。")


def ask_numeric_filter(default: str = "pure") -> str:
    choices = {"1": "none", "2": "pure", "3": "any"}
    default_choice = {value: key for key, value in choices.items()}[default]
    print("数字域名过滤方式：")
    print("  1. 不过滤数字")
    print("  2. 过滤纯数字主域名")
    print("  3. 完全过滤包含数字的域名")
    while True:
        choice = input(f"请选择 [{default_choice}]：").strip() or default_choice
        if choice in choices:
            return choices[choice]
        print("请输入 1、2 或 3。")


def nearby_enforced(args: argparse.Namespace) -> bool:
    """Return True when DNS proximity is a hard requirement for this run."""
    return args.scope in {"exact", "asn"} and not args.allow_off_prefix


def print_default_config(args: argparse.Namespace) -> None:
    print("\n选项 1 默认参数配置：")
    print(f"  搜索范围：{args.scope}（默认同 ASN 多前缀）")
    if args.domain_file:
        print(f"  域名列表文件：{args.domain_file}")
    print("  自动检测 BGP 前缀：是")
    print(f"  每批数量：{args.batch_size}")
    print(f"  最大候选：{args.max_candidates}（全部检测完成）")
    print(f"  同 ASN 最大前缀数：{args.max_prefixes}")
    print(f"  检测超时：{args.timeout:g} 秒")
    print(f"  握手检测次数：{args.stability_attempts}（仅作参考）")
    print(f"  要求解析到查询前缀内：{'是（硬性条件，可排除已接入 CDN 的域名）' if nearby_enforced(args) else '否（仅作参考）'}")
    print(f"  数字过滤：{NUMERIC_FILTER_LABELS[args.numeric_filter]}")
    print(f"  主流顶级域名过滤：{'是' if not args.allow_all_tlds else '否'}")
    if not args.allow_all_tlds:
        print(f"  允许的顶级域名：{args.mainstream_tlds}")
    print(f"  跳过历史已验证域名：{'是' if not args.recheck else '否'}")
    print(f"  历史文件：{args.history_file}")
    print(f"  结果文件：{args.output}")
    print(f"  网站质量预检：{'否' if args.skip_quality_check else '是'}")


def interactive_setup(args: argparse.Namespace) -> argparse.Namespace | None:
    if args.non_interactive or not sys.stdin.isatty():
        return args

    print("=" * 66)
    print(" REALITY 邻近目标域名查找器 V1.1.2")
    print(" 先选择搜索范围，再选择默认参数或自定义参数")
    print("=" * 66)

    print("\n请选择搜索范围：")
    print("  1. 精确 BGP 前缀")
    print("  2. 同 ASN 的多个 BGP 前缀（推荐）")
    print("  3. 自定义域名列表（需要域名列表文件）")
    scope_choices = {"1": "exact", "2": "asn", "3": "custom"}
    default_scope = {"exact": "1", "asn": "2", "custom": "3"}.get(args.scope, "2")
    while True:
        scope_choice = input(f"请输入范围 [ {default_scope} ]：").strip() or default_scope
        if scope_choice in scope_choices:
            args.scope = scope_choices[scope_choice]
            break
        print("请输入 1、2 或 3。")
    if args.scope == "custom":
        args.domain_file = ask_text("请输入域名列表文件路径", args.domain_file or "")
        if not args.domain_file:
            print("该模式必须提供域名列表文件。")
            return None

    print_default_config(args)
    print("\n请选择运行方式：")
    print("  1. 使用全部默认参数，一键开始")
    print("  2. 自定义参数")
    while True:
        choice = input("请输入选项 [1]：").strip()
        if choice in {"", "1"}:
            print("\n已选择默认参数，开始检测……\n")
            return args
        if choice == "2":
            break
        print("请输入 1 或 2。")

    print("\n进入自定义参数设置。直接按回车可使用方括号中的默认值。\n")

    auto_detect_prefix = ask_yes_no("是否自动检测 BGP 前缀", True)
    if auto_detect_prefix:
        args.prefix = None
    else:
        while True:
            prefix_value = ask_text("请输入 BGP 前缀", args.prefix or "")
            if prefix_value:
                args.prefix = prefix_value
                break
            print("手动模式下 BGP 前缀不能为空。")
    args.batch_size = ask_positive_int("每批并发检测多少个域名", args.batch_size)
    args.max_candidates = ask_positive_int("本次最多检测多少个候选域名", args.max_candidates)
    args.max_prefixes = ask_positive_int("同 ASN 模式最多查询多少个前缀", args.max_prefixes)
    args.timeout = ask_positive_float("单个域名检测超时（秒）", args.timeout)
    args.stability_attempts = ask_positive_int(
        "每个基础通过域名总共检测多少次握手（仅作参考）",
        args.stability_attempts,
    )
    if args.scope in {"exact", "asn"}:
        require_nearby = ask_yes_no(
            "是否要求域名当前仍解析到查询过的前缀内（关闭后可能选中已接入 CDN 的域名）",
            not args.allow_off_prefix,
        )
        args.allow_off_prefix = not require_nearby
    else:
        args.allow_off_prefix = True
        print("自定义域名列表模式不把网络邻近作为入选硬性条件。")
    args.numeric_filter = ask_numeric_filter(args.numeric_filter)
    filter_mainstream_tlds = ask_yes_no("是否只允许主流顶级域名", not args.allow_all_tlds)
    args.allow_all_tlds = not filter_mainstream_tlds
    if filter_mainstream_tlds:
        args.mainstream_tlds = ask_text(
            "允许的顶级域名（使用英文逗号分隔）",
            args.mainstream_tlds,
        )
    skip_checked = ask_yes_no("是否跳过历史中已经验证过的域名", not args.recheck)
    args.recheck = not skip_checked
    args.history_file = ask_text("历史标记文件", args.history_file)
    args.output = ask_text("结果输出文件", args.output)
    args.skip_quality_check = not ask_yes_no("是否启用网站质量预检", True)

    print("\n当前设置：")
    print(f"  搜索范围：{args.scope}")
    if args.domain_file:
        print(f"  域名列表：{args.domain_file}")
    print(f"  自动检测 BGP 前缀：{'是' if args.prefix is None else '否'}")
    if args.prefix is not None:
        print(f"  BGP 前缀：{args.prefix}")
    print(f"  每批数量：{args.batch_size}")
    print(f"  最大候选：{args.max_candidates}（全部检测完成）")
    print(f"  检测超时：{args.timeout:g} 秒")
    print(f"  握手检测次数：{args.stability_attempts}（仅作参考）")
    print(f"  要求解析到查询前缀内：{'是（硬性条件，可排除已接入 CDN 的域名）' if nearby_enforced(args) else '否（仅作参考）'}")
    print(f"  数字过滤：{NUMERIC_FILTER_LABELS[args.numeric_filter]}")
    print(f"  主流顶级域名过滤：{'是' if not args.allow_all_tlds else '否'}")
    if not args.allow_all_tlds:
        print(f"  允许的顶级域名：{args.mainstream_tlds}")
    print(f"  跳过历史已验证域名：{'是' if not args.recheck else '否'}")
    print(f"  历史文件：{args.history_file}")
    print(f"  输出文件：{args.output}\n")
    if not ask_yes_no("确认开始检测", True):
        print("已取消。")
        return None
    print()
    return args


def main() -> int:
    configure_output_encoding()
    try:
        args = interactive_setup(parse_args())
    except (EOFError, KeyboardInterrupt):
        print("\n操作已取消。")
        return 130
    if args is None:
        return 0
    if (
        args.batch_size < 1 or args.max_candidates < 1 or args.max_prefixes < 1
        or args.timeout <= 0 or args.stability_attempts < 1
    ):
        print("批次、候选数、前缀数、超时和握手次数必须大于 0。", file=sys.stderr)
        return 2
    try:
        allowed_tlds = None if args.allow_all_tlds else parse_tld_list(args.mainstream_tlds)
    except ValueError as exc:
        print(f"顶级域名设置错误：{exc}", file=sys.stderr)
        return 2
    if not shutil.which("openssl"):
        print("系统中没有找到 openssl，请先安装。", file=sys.stderr)
        return 2

    crux_key = (args.crux_key or "").strip()
    tranco_ranks: dict[str, int] | None = None
    if args.tranco_file:
        try:
            tranco_ranks = load_tranco_ranks(args.tranco_file)
        except RuntimeError as exc:
            print(f"Tranco 列表加载失败：{exc}", file=sys.stderr)
            return 2
        print(f"Tranco 列表：已载入 {len(tranco_ranks)} 条记录")
    traffic_check_enabled = bool(crux_key or tranco_ranks)
    if traffic_check_enabled:
        sources = []
        if crux_key:
            sources.append("CrUX")
        if tranco_ranks:
            sources.append(f"Tranco（前 {args.tranco_max_rank} 名）")
        print(f"访问量筛选：开启，数据源 {'、'.join(sources)}")
    else:
        print("访问量筛选：关闭（未提供 --crux-key 或 --tranco-file）")

    history_path = Path(args.history_file).expanduser()
    try:
        history = load_history(history_path)
        public_ip = get_public_ipv4(args.timeout)
        if args.prefix:
            network = ipaddress.ip_network(args.prefix, strict=False)
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError("目前只支持 IPv4 前缀")
            try:
                _, asn, country = get_network_metadata(public_ip, args.timeout)
            except Exception:
                asn, country = "", ""
        else:
            try:
                network, asn, country = get_network_metadata(public_ip, args.timeout)
            except Exception:
                network = get_bgp_prefix(public_ip, args.timeout)
                asn, country = "", ""

        networks: tuple[ipaddress.IPv4Network, ...]
        if args.scope == "exact":
            networks = (network,)
            candidates = fetch_candidates_for_networks(
                networks, args.timeout, args.numeric_filter, allowed_tlds
            )
        elif args.scope == "asn":
            networks = tuple(
                get_announced_ipv4_prefixes(
                    asn, args.timeout, network, args.max_prefixes
                )
            )
            print(f"同 ASN 模式：将查询 {len(networks)} 个前缀")
            candidates = fetch_candidates_for_networks(
                networks, args.timeout, args.numeric_filter, allowed_tlds
            )
        else:
            networks = (network,)
            if not args.domain_file:
                raise RuntimeError("custom 模式必须指定 --domain-file")
            candidates = load_domain_file(args.domain_file)
            candidates = [
                item for item in candidates
                if not should_filter_numeric_domain(item.hostname, args.numeric_filter)
                and (allowed_tlds is None or has_allowed_tld(item.hostname, allowed_tlds))
            ]

        print(f"VPS 公网 IPv4：{public_ip}")
        print(f"搜索范围      ：{args.scope}")
        print(f"BGP 前缀      ：{', '.join(str(item) for item in networks)}")
        print(f"ASN/国家地区  ：{asn or '-'} / {country or '-'}")
        print(f"发现候选域名  ：{len(candidates)}")
    except (RuntimeError, ValueError, urllib.error.URLError, json.JSONDecodeError) as exc:
        print(f"域名发现失败：{exc}", file=sys.stderr)
        return 1

    if not candidates:
        print("没有找到候选域名。", file=sys.stderr)
        return 1
    history_entries = history.get("entries", {})
    skipped_history = 0
    if not args.recheck:
        before = len(candidates)
        candidates = [item for item in candidates if item.hostname not in history_entries]
        skipped_history = before - len(candidates)
    print(f"历史跳过：{'关闭' if args.recheck else f'开启，跳过 {skipped_history} 个'}")
    if not candidates:
        print("没有需要验证的候选域名。", file=sys.stderr)
        return 1

    # exact 和 asn 两种模式都在已知前缀内发现候选，因此当前 DNS 必须仍然解析
    # 回这些前缀；否则域名已经搬走或接入 CDN，dest 转发会离开本机房。
    require_nearby = nearby_enforced(args)
    core_results: list[TestResult] = []
    tested = 0
    quality_checked = 0
    traffic_checked = 0
    candidates = candidates[: args.max_candidates]
    print(f"本次将完整处理 {len(candidates)} 个候选，每批 {args.batch_size} 个")
    for offset in range(0, len(candidates), args.batch_size):
        raw_batch = candidates[offset : offset + args.batch_size]
        print(f"--- 第 {offset // args.batch_size + 1} 批：{len(raw_batch)} 个候选 ---")
        if args.skip_quality_check:
            batch = raw_batch
        else:
            print("正在进行本批 HTTP 网站质量预检……")
            batch, rejected_candidates = filter_quality_candidates(
                raw_batch, args.timeout, min(args.batch_size, 16)
            )
            quality_checked += len(raw_batch)
            for rejected_candidate in rejected_candidates:
                print(f"[过滤] {rejected_candidate.hostname}  {rejected_candidate.quality_reason}")
            print(f"本批质量预检：保留 {len(batch)} 个，过滤 {len(rejected_candidates)} 个")
        if batch and traffic_check_enabled:
            print("正在进行本批访问量筛选……")
            batch, low_traffic = filter_traffic_candidates(
                batch, crux_key, tranco_ranks, args.tranco_max_rank,
                args.timeout, min(args.batch_size, 8),
            )
            traffic_checked += len(batch) + len(low_traffic)
            for low_traffic_candidate in low_traffic:
                print(f"[过滤] {low_traffic_candidate.hostname}  {low_traffic_candidate.traffic_reason}")
            print(f"本批访问量筛选：保留 {len(batch)} 个，过滤 {len(low_traffic)} 个")
        if not batch:
            print()
            continue
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(batch)) as executor:
            futures = [
                executor.submit(
                    evaluate_candidate, item, networks, args.timeout,
                    require_nearby, args.stability_attempts
                )
                for item in batch
            ]
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                print_result(result)
                tested += 1
                mark_checked(history, result, networks, args.scope)
                if result.success:
                    core_results.append(result)
        # 每批保存一次即可；逐个域名重写整个 JSON 会带来大量重复写入。
        try:
            save_history(history_path, history)
        except OSError as exc:
            print(f"无法保存历史标记文件：{exc}", file=sys.stderr)
            return 1
        print()

    selected = sorted(
        core_results,
        key=lambda item: (
            not item.h2, -item.stability_rate,
            item.latency_median_ms if item.latency_median_ms is not None else float("inf"),
            item.hostname,
        ),
    )
    if not args.skip_quality_check:
        print(f"网页质量预检总计：{quality_checked} 个候选")
    if traffic_check_enabled:
        print(f"访问量筛选总计：{traffic_checked} 个候选")
    print(
        f"已处理 {len(candidates)} 个候选，其中 {tested} 个进入 TLS 检测；"
        f"实际找到 {len(selected)} 个核心条件合格目标。"
    )
    if not selected:
        print("没有找到兼容的目标域名。", file=sys.stderr)
        return 1

    output_path = Path(args.output).expanduser()
    write_output(
        output_path, selected, str(public_ip),
        ", ".join(str(item) for item in networks), args.scope, asn, country
    )
    print("\n推荐目标：")
    for line in build_recommendation_table(selected):
        print(line)
    print(f"\n结果已保存到：{output_path.resolve()}")
    print("\n排名第一的技术候选配置：")
    print(f"  dest：{selected[0].hostname}:443")
    print(f"  serverNames：{selected[0].hostname}")
    print(f"  客户端 serverName：{selected[0].hostname}")
    print("\n基础条件决定是否入选；握手成功率和延迟仅用于参考和排序。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
