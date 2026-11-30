#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GeoIP / ASN 本地查询与智能绕路分析模块
"""

import ipaddress
import os
import urllib.request

try:
    import maxminddb
except ImportError:
    maxminddb = None

KNOWN_ASN_LABELS = {
    4134: "中国电信 163",
    4809: "中国电信 CN2",
    23764: "中国电信 CTGNet",
    4837: "中国联通 169",
    9929: "中国联通 9929(A网)",
    10099: "中国联通 CUG",
    9808: "中国移动",
    58453: "中国移动 CMI",
    2914: "NTT",
    174: "Cogent",
    3356: "Lumen",
    6939: "HE.net",
    1299: "Arelion",
    3257: "GTT",
    6453: "Tata",
    3491: "PCCW",
    4637: "Telstra",
    4788: "TMNet(马来)",
    31898: "Oracle Cloud",
    16509: "Amazon AWS",
    15169: "Google",
    13335: "Cloudflare",
}

US_EU_COUNTRIES = {"US", "CA", "DE", "GB", "FR", "NL", "IE", "IT", "ES", "SE", "CH", "PL"}
EU_COUNTRIES = {"DE", "GB", "FR", "NL", "IE", "IT", "ES", "SE", "CH", "PL"}
US_COUNTRIES = {"US", "CA"}


class GeoResolver:
    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.asn_path = os.path.join(data_dir, "GeoLite2-ASN.mmdb")
        self.country_path = os.path.join(data_dir, "GeoLite2-Country.mmdb")
        self._asn_reader = None
        self._country_reader = None
        self.reload()

    def reload(self) -> dict:
        self.close()
        if maxminddb is not None:
            if os.path.exists(self.asn_path):
                try:
                    self._asn_reader = maxminddb.open_database(self.asn_path)
                except Exception:
                    self._asn_reader = None
            if os.path.exists(self.country_path):
                try:
                    self._country_reader = maxminddb.open_database(self.country_path)
                except Exception:
                    self._country_reader = None
        return self.status()

    def close(self) -> None:
        if self._asn_reader:
            try:
                self._asn_reader.close()
            except Exception:
                pass
            self._asn_reader = None
        if self._country_reader:
            try:
                self._country_reader.close()
            except Exception:
                pass
            self._country_reader = None

    def status(self) -> dict:
        return {
            "maxminddb_installed": maxminddb is not None,
            "asn_ready": self._asn_reader is not None,
            "country_ready": self._country_reader is not None,
        }

    def lookup_ip(self, ip: str) -> dict:
        if not ip or ip == "*":
            return {"asn": None, "as_org": "", "country": "", "country_name": "", "is_private": False}
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                return {"asn": None, "as_org": "内网/保留", "country": "LAN", "country_name": "内网", "is_private": True}
        except ValueError:
            return {"asn": None, "as_org": "", "country": "", "country_name": "", "is_private": False}

        asn = None
        as_org = ""
        country = ""
        country_name = ""

        if self._asn_reader:
            try:
                rec = self._asn_reader.get(ip) or {}
                asn = rec.get("autonomous_system_number")
                as_org = rec.get("autonomous_system_organization") or ""
            except Exception:
                pass

        if self._country_reader:
            try:
                rec = self._country_reader.get(ip) or {}
                c = rec.get("country") or rec.get("registered_country") or {}
                country = c.get("iso_code") or ""
                names = c.get("names") or {}
                country_name = names.get("zh-CN") or names.get("en") or country
            except Exception:
                pass

        label = KNOWN_ASN_LABELS.get(asn, as_org) if asn else as_org
        return {
            "asn": asn,
            "as_org": label,
            "country": country,
            "country_name": country_name,
            "is_private": False,
        }

    def enrich_hops(self, hops: list[dict], region_key: str = "", is_return: bool = False) -> tuple[list[dict], str]:
        enriched = []
        countries = set()
        asns = set()

        for h in hops:
            ip = h.get("ip", "*")
            info = self.lookup_ip(ip)
            if info["country"] and info["country"] != "LAN":
                countries.add(info["country"])
            if info["asn"]:
                asns.add(info["asn"])
            enriched.append({
                **h,
                "asn": info["asn"],
                "as_org": info["as_org"],
                "country": info["country"],
                "country_name": info["country_name"],
            })

        tag = classify_return_route(region_key, countries, asns, enriched) if is_return else classify_route(region_key, countries, asns, enriched)
        return enriched, tag


def classify_return_route(region_key: str, countries: set[str], asns: set[int], hops: list[dict]) -> str:
    if not hops:
        return ""
    backbone = ""
    if 4809 in asns or 23764 in asns:
        backbone = "CN2"
    elif 9929 in asns or 10099 in asns:
        backbone = "9929"
    elif 58453 in asns or 9808 in asns:
        backbone = "CMI"
    elif 4134 in asns:
        backbone = "163"
    elif 4837 in asns or 17816 in asns:
        backbone = "169"

    rtts = [float(h["rtt_ms"]) for h in hops if h.get("ip") != "*" and h.get("rtt_ms") is not None]
    cn_rtts = [float(h["rtt_ms"]) for h in hops if h.get("ip") != "*" and h.get("country") == "CN" and h.get("rtt_ms") is not None]
    eff_rtt = min(cn_rtts) if cn_rtts else (rtts[-1] if rtts else 0.0)

    src_country = ""
    for h in hops:
        if h.get("ip") != "*" and h.get("country") and h["country"] != "LAN":
            src_country = h["country"]
            break
    transit = {c for c in countries if c and c not in ("CN", src_country)}
    src_is_us = (src_country in US_COUNTRIES) or ("us" in region_key.lower()) or ("美国" in region_key)

    if src_is_us:
        real_transit = transit - EU_COUNTRIES if (eff_rtt > 0 and eff_rtt < 260) else transit
        if (countries & EU_COUNTRIES and (eff_rtt == 0 or eff_rtt >= 260)) or eff_rtt >= 270:
            state = "绕路"
        elif real_transit:
            state = "中转"
        else:
            state = "直连"
    else:
        if (transit & US_EU_COUNTRIES and eff_rtt >= 115) or eff_rtt >= 140:
            state = "绕路"
        elif transit:
            state = "中转"
        else:
            state = "直连"

    return f"{backbone} · {state}" if backbone else state


def classify_route(region_key: str, countries: set[str], asns: set[int], hops: list[dict]) -> str:
    if not hops:
        return ""
    apac_countries = {"JP", "KR", "SG", "HK", "TW", "MY", "ID", "TH", "VN", "PH", "IN", "AU", "NZ"}
    dest_country = ""
    final_rtt = 0.0
    for h in reversed(hops):
        if h.get("ip") and h["ip"] != "*":
            if not dest_country and h.get("country") and h["country"] != "LAN":
                dest_country = h["country"]
            if final_rtt == 0.0 and h.get("rtt_ms") is not None:
                final_rtt = float(h["rtt_ms"])
        if dest_country and final_rtt > 0.0:
            break

    is_apac = region_key.startswith("ap-") or region_key.startswith("il-") or (dest_country in apac_countries)
    is_eu = region_key.startswith(("eu-", "uk-")) or (dest_country in EU_COUNTRIES)
    is_na = region_key.startswith(("us-", "ca-", "mx-")) or (dest_country in US_COUNTRIES)
    is_sa_mea = region_key.startswith(("sa-", "me-", "af-"))

    # 第三国集合（剔除出发地 CN 与目的地国）
    transit = {c for c in countries if c and c not in ("CN", dest_country)}

    if is_apac:
        # 物理延迟 < 115ms 排除 NTT(US) 等跨国骨干 GeoIP 误标
        if final_rtt > 0 and final_rtt < 115:
            real_transit = transit - US_EU_COUNTRIES
            return "中转" if real_transit else "直连"
        if final_rtt >= 140:
            return "绕路"
        if transit & US_EU_COUNTRIES:
            return "绕路"
        return "中转" if transit else "直连"

    if is_eu:
        if (countries & US_COUNTRIES) or final_rtt >= 265:
            return "绕路"
        return "中转" if transit else "直连"

    if is_na:
        # 经欧洲绕道北美物理延迟通常 >= 260ms；排除 Arelion(SE) 在美西节点的 GeoIP 误标
        if (countries & EU_COUNTRIES) and (final_rtt == 0 or final_rtt >= 260):
            return "绕路"
        if final_rtt >= 270:
            return "绕路"
        real_transit = transit - (EU_COUNTRIES if (final_rtt > 0 and final_rtt < 260) else set())
        return "中转" if real_transit else "直连"

    if is_sa_mea:
        if (countries & EU_COUNTRIES) and not region_key.startswith("me-"):
            return "绕路"
        return "中转" if transit else "直连"

    return "中转" if transit else "直连"


def download_mmdb_files(data_dir: str) -> dict:
    """
    下载免费 GeoLite2-ASN / GeoLite2-Country MMDB (P3TERX 镜像)
    """
    os.makedirs(data_dir, exist_ok=True)
    urls = {
        "GeoLite2-ASN.mmdb": "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb",
        "GeoLite2-Country.mmdb": "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb",
    }
    res = {}
    for fname, url in urls.items():
        dst = os.path.join(data_dir, fname)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "OracleScanner/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read()
            if len(data) > 100_000:
                with open(dst, "wb") as f:
                    f.write(data)
                res[fname] = f"ok ({len(data) // 1024} KB)"
            else:
                res[fname] = "error: file too small"
        except Exception as exc:
            res[fname] = f"error: {exc}"
    return res
