#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Oracle Cloud 全大区同步、可注册区域监控与 JS 自愈模块
"""

import json
import re
import socket
import ssl
import urllib.error
import urllib.request

DEFAULT_SIGNUP_API = "https://signup-api.cloud.oracle.com/20200828/region?clientId=SignupUI&oracleEmployee=false"
SIGNUP_ORIGIN = "https://signup.cloud.oracle.com"
PUBLIC_IP_RANGES_URL = "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

# 常见 OCI 大区元数据种子表（public_ip_ranges.json 出现的新区会自动补充）
SEED_REGIONS = {
    # APAC 亚太
    "ap-tokyo-1": ("日本 · 东京", "APAC"),
    "ap-osaka-1": ("日本 · 大阪", "APAC"),
    "ap-seoul-1": ("韩国 · 首尔", "APAC"),
    "ap-chuncheon-1": ("韩国 · 春川", "APAC"),
    "ap-singapore-1": ("新加坡 (1区)", "APAC"),
    "ap-singapore-2": ("新加坡 (2区)", "APAC"),
    "ap-sydney-1": ("澳大利亚 · 悉尼", "APAC"),
    "ap-melbourne-1": ("澳大利亚 · 墨尔本", "APAC"),
    "ap-mumbai-1": ("印度 · 孟买", "APAC"),
    "ap-hyderabad-1": ("印度 · 海得拉巴", "APAC"),
    "ap-kulai-1": ("马来西亚 · 古来", "APAC"),
    "ap-batam-1": ("印尼 · 巴淡岛", "APAC"),
    # North America 北美
    "us-sanjose-1": ("美国 · 圣何塞", "NA"),
    "us-phoenix-1": ("美国 · 凤凰城", "NA"),
    "us-ashburn-1": ("美国 · 阿什本", "NA"),
    "us-chicago-1": ("美国 · 芝加哥", "NA"),
    "ca-toronto-1": ("加拿大 · 多伦多", "NA"),
    "ca-montreal-1": ("加拿大 · 蒙特利尔", "NA"),
    "mx-queretaro-1": ("墨西哥 · 克雷塔罗", "NA"),
    "mx-monterrey-1": ("墨西哥 · 蒙特雷", "NA"),
    # Europe 欧洲
    "uk-london-1": ("英国 · 伦敦", "EU"),
    "uk-cardiff-1": ("英国 · 卡迪夫", "EU"),
    "eu-frankfurt-1": ("德国 · 法兰克福", "EU"),
    "eu-amsterdam-1": ("荷兰 · 阿姆斯特丹", "EU"),
    "eu-zurich-1": ("瑞士 · 苏黎世", "EU"),
    "eu-paris-1": ("法国 · 巴黎", "EU"),
    "eu-marseille-1": ("法国 · 马赛", "EU"),
    "eu-milan-1": ("意大利 · 米兰", "EU"),
    "eu-madrid-1": ("西班牙 · 马德里", "EU"),
    "eu-stockholm-1": ("瑞典 · 斯德哥尔摩", "EU"),
    # MEA / SA
    "me-dubai-1": ("阿联酋 · 迪拜", "MEA"),
    "me-abudhabi-1": ("阿联酋 · 阿布扎比", "MEA"),
    "me-jeddah-1": ("沙特 · 吉达", "MEA"),
    "me-riyadh-1": ("沙特 · 利雅得", "MEA"),
    "il-jerusalem-1": ("以色列 · 耶路撒冷", "MEA"),
    "af-johannesburg-1": ("南非 · 约翰内斯堡", "MEA"),
    "sa-saopaulo-1": ("巴西 · 圣保罗", "SA"),
    "sa-vinhedo-1": ("巴西 · 维涅杜", "SA"),
    "sa-santiago-1": ("智利 · 圣地亚哥", "SA"),
    "sa-bogota-1": ("哥伦比亚 · 波哥大", "SA"),
}


def guess_area(region_key: str) -> str:
    if region_key in SEED_REGIONS:
        return SEED_REGIONS[region_key][1]
    if region_key.startswith("ap-"):
        return "APAC"
    if region_key.startswith(("us-", "ca-", "mx-")):
        return "NA"
    if region_key.startswith(("eu-", "uk-")):
        return "EU"
    if region_key.startswith(("me-", "il-", "af-")):
        return "MEA"
    if region_key.startswith("sa-"):
        return "SA"
    return "OTHER"


def resolve_endpoint_ips(host: str, region_key: str = "") -> tuple[str | None, str | None]:
    v4 = None
    v6 = None
    ds_host = f"objectstorage.{region_key}.ds.oci.customer-oci.com" if region_key else host

    for h in (host, ds_host):
        if v4:
            break
        try:
            for res in socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_STREAM):
                v4 = res[4][0]
                break
        except OSError:
            pass

    for h in (ds_host, host):
        if v6:
            break
        try:
            for res in socket.getaddrinfo(h, 443, socket.AF_INET6, socket.SOCK_STREAM):
                v6 = res[4][0]
                break
        except OSError:
            pass

    return v4, v6


def resolve_single_family(target: str, family: int) -> str | None:
    target = (target or "").strip()
    if not target:
        return None
    af = socket.AF_INET6 if family == 6 else socket.AF_INET
    try:
        for res in socket.getaddrinfo(target, 443, af, socket.SOCK_STREAM):
            return res[4][0]
    except OSError:
        return None
    return None


def fetch_public_ip_ranges() -> dict:
    """
    拉取 Oracle 官方 public_ip_ranges.json，返回 {region_key: {"cidrs_v4": [...], "cidrs_v6": [...]}}
    """
    req = urllib.request.Request(
        PUBLIC_IP_RANGES_URL,
        headers={"User-Agent": "Mozilla/5.0 OracleScanner/1.0"},
    )
    with urllib.request.urlopen(req, timeout=25, context=SSL_CTX) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    regions: dict[str, dict] = {}
    for entry in data.get("regions", []):
        rname = (entry.get("region") or "").strip().lower()
        if not rname:
            continue
        # 过滤政府云/隔离云等非商业大区
        if rname.startswith(("us-gov-", "us-langley-", "us-luke-", "uk-gov-", "eu-dcc-", "ap-dcc-", "me-dcc-")):
            continue
        regions.setdefault(rname, {"cidrs": entry.get("cidrs", [])})
    return regions


def _http_get_text(url: str, headers: dict | None = None, timeout: float = 15.0) -> tuple[int, str]:
    hdrs = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        **(headers or {}),
    }
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def _extract_home_regions(data: dict) -> list[dict]:
    """
    解析 signup-api 返回的 items[*].homeRegions[*]
    """
    found: dict[str, dict] = {}
    items = data.get("items")
    if not isinstance(items, list):
        return []

    for item in items:
        if not isinstance(item, dict):
            continue
        hrs = item.get("homeRegions")
        if not isinstance(hrs, list):
            continue
        for hr in hrs:
            if not isinstance(hr, dict):
                continue
            rid = str(hr.get("id") or hr.get("regionName") or hr.get("name") or "").strip()
            rname = str(hr.get("regionName") or hr.get("id") or hr.get("name") or "").strip()
            if not rid and not rname:
                continue
            key = (rname or rid).lower()
            found[key] = {
                "id": rid,
                "regionName": rname,
                "realm": str(hr.get("realm") or item.get("realm") or ""),
                "regionGroup": str(item.get("name") or item.get("id") or ""),
                "raw": hr,
            }
    return list(found.values())


def self_heal_signup_api() -> tuple[str | None, str]:
    """
    当 signup-api 出现 404 或结构变化时的 3 步自愈探测：
    1. 请求 https://signup.cloud.oracle.com/ 匹配 /static/js/main.*.chunk.js
    2. 下载 JS，搜索 HOME_REGIONS_LIST / oracleEmployee= / signup.cloud.oracle.com
    3. 带 Origin 验证新接口
    """
    status, html = _http_get_text(f"{SIGNUP_ORIGIN}/", timeout=15.0)
    if status != 200:
        return None, f"获取注册首页失败 HTTP {status}"

    m = re.search(r'(/static/js/main\.[a-z0-9]+\.chunk\.js)', html)
    if not m:
        return None, "未在首页 HTML 中匹配到 main.*.chunk.js"

    js_url = f"{SIGNUP_ORIGIN}{m.group(1)}"
    js_status, js_text = _http_get_text(js_url, timeout=25.0)
    if js_status != 200:
        return None, f"下载 JS 失败 HTTP {js_status}: {js_url}"

    # 寻找路径片段（包含 oracleEmployee= 或 /region）
    path_match = re.search(r'["\']([^"\']*?/region\?[^"\']*?oracleEmployee=[^"\']*)["\']', js_text)
    if not path_match:
        path_match = re.search(r'["\'](/\d{8}/region\?[^"\']+)["\']', js_text)
    if not path_match:
        return None, "JS 中未定位到 region API 路径"

    api_path = path_match.group(1)
    # 寻找 API 根域名
    host_match = re.search(r'https://([a-z0-9.-]*signup[a-z0-9.-]*\.oracle\.com)', js_text, re.I)
    api_host = host_match.group(1) if host_match else "signup-api.cloud.oracle.com"
    candidate_url = api_path if api_path.startswith("http") else f"https://{api_host}{api_path}"
    if "oracleEmployee=" not in candidate_url:
        sep = "&" if "?" in candidate_url else "?"
        candidate_url = f"{candidate_url}{sep}clientId=SignupUI&oracleEmployee=false"

    # 验证新接口
    v_status, v_body = _http_get_text(candidate_url, headers={"Origin": SIGNUP_ORIGIN}, timeout=15.0)
    if v_status != 200:
        return None, f"自愈候选接口验证失败 HTTP {v_status}: {candidate_url}"
    try:
        v_json = json.loads(v_body)
        regions = _extract_home_regions(v_json)
        if not regions:
            return None, f"自愈候选接口返回无 homeRegions: {candidate_url}"
    except Exception as exc:
        return None, f"自愈候选接口 JSON 解析失败: {exc}"

    return candidate_url, f"自愈成功，已更新接口为 {candidate_url}"


def check_signup_regions(api_url: str = DEFAULT_SIGNUP_API) -> dict:
    """
    查询当前可注册的 Oracle Home Regions，自动处理 403 限频与 404/结构变化自愈
    """
    status, body = _http_get_text(api_url, headers={"Origin": SIGNUP_ORIGIN}, timeout=15.0)

    if status == 403:
        return {
            "ok": False,
            "rate_limited": True,
            "api_url": api_url,
            "error": "HTTP 403 Too many requests，已跳过本轮等待下周期",
            "regions": [],
        }

    regions: list[dict] = []
    need_heal = (status != 200)
    if status == 200:
        try:
            data = json.loads(body)
            regions = _extract_home_regions(data)
            if not regions:
                need_heal = True
        except Exception:
            need_heal = True

    healed_msg = ""
    if need_heal:
        new_url, heal_info = self_heal_signup_api()
        healed_msg = heal_info
        if new_url:
            api_url = new_url
            status2, body2 = _http_get_text(api_url, headers={"Origin": SIGNUP_ORIGIN}, timeout=15.0)
            if status2 == 200:
                try:
                    regions = _extract_home_regions(json.loads(body2))
                except Exception:
                    regions = []

    if not regions:
        return {
            "ok": False,
            "rate_limited": False,
            "api_url": api_url,
            "error": healed_msg or f"HTTP {status}",
            "regions": [],
        }

    # 检查 kulai / malaysia 关键词
    kulai_hits = [
        r for r in regions
        if any(k in (r["id"] + " " + r["regionName"]).lower() for k in ("kulai", "malaysia", "ap-kulai"))
    ]

    return {
        "ok": True,
        "rate_limited": False,
        "api_url": api_url,
        "healed_msg": healed_msg,
        "regions": regions,
        "kulai_hits": kulai_hits,
    }
