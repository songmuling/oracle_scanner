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

    def enrich_hops(self, hops: list[dict], region_key: str = "") -> tuple[list[dict], str]:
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

        tag = classify_route(region_key, countries, asns, enriched)
        return enriched, tag


def classify_route(region_key: str, countries: set[str], asns: set[int], hops: list[dict]) -> str:
    if not hops:
        return "未知"
    apac_countries = {"JP", "KR", "SG", "HK", "TW", "MY", "ID", "TH", "VN", "PH", "IN", "AU", "NZ"}
    eu_dest_countries = EU_COUNTRIES
    us_dest_countries = US_COUNTRIES
    dest_country = ""
    for h in reversed(hops):
        if h.get("country") and h["country"] != "LAN":
            dest_country = h["country"]
            break

    is_apac = region_key.startswith("ap-") or region_key.startswith("il-") or (dest_country in apac_countries)
    is_eu = region_key.startswith(("eu-", "uk-")) or (dest_country in eu_dest_countries)
    is_na = region_key.startswith(("us-", "ca-", "mx-")) or (dest_country in us_dest_countries)
    is_sa_mea = region_key.startswith(("sa-", "me-", "af-"))

    rtts = [h["rtt_ms"] for h in hops if h.get("rtt_ms") is not None]
    max_rtt = max(rtts) if rtts else 0.0

    tags = []
    if 4809 in asns or 23764 in asns:
        tags.append("CN2")
    elif 9929 in asns or 10099 in asns:
        tags.append("联通9929")
    elif 4134 in asns:
        tags.append("电信163")
    elif 4837 in asns:
        tags.append("联通169")
    elif 58453 in asns or 9808 in asns:
        tags.append("移动CMI")

    if is_apac:
        is_jp_dest = (dest_country == "JP") or ("ap-tokyo" in region_key) or ("ap-osaka" in region_key)
        if countries & US_COUNTRIES:
            tags.append("绕美")
        elif countries & EU_COUNTRIES:
            tags.append("绕欧")
        elif 2914 in asns and not is_jp_dest:
            tags.append("经NTT")
        elif countries and not (countries & US_EU_COUNTRIES):
            if max_rtt > 0 and max_rtt < 180:
                tags.append("直连")
    elif is_eu:
        if countries & US_COUNTRIES:
            tags.append("绕美")
        elif countries:
            tags.append("直达" if max_rtt < 220 else "常规")
    elif is_na:
        if countries & EU_COUNTRIES:
            tags.append("绕欧")
        elif countries:
            tags.append("直达" if max_rtt < 220 else "常规")
    elif is_sa_mea:
        if countries & EU_COUNTRIES and not region_key.startswith("me-"):
            tags.append("绕欧")
        elif countries & US_COUNTRIES:
            tags.append("经美")
        elif countries:
            tags.append("直达" if max_rtt < 240 else "常规")
    else:
        if countries:
            tags.append("直达" if max_rtt < 220 else "常规")

    return " · ".join(tags) if tags else "常规"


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
