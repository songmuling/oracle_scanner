#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Oracle Scanner Hub - 中心调度、Oracle 可用区监控与双栈历史分析中心
- Nezha 长轮询模式调度 Agent（BL 电信 / LD 联通 / 其他探针）
- 15 分钟自动采集全量 Oracle 大区 IPv4/IPv6 延迟与丢包入库 (SQLite WAL)
- 3 小时自动监控 Oracle Signup 可注册大区 + JS 自愈探测 + 新增区域告警
- 本地 GeoLite2-ASN / Country 解析 + 绕路智能打标
"""

import base64
import gzip
import json
import os
import queue
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(DATA_DIR, "oracle_scanner.db")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)
sys.path.insert(0, BASE_DIR)

import feishu_bot  # noqa: E402
import geo  # noqa: E402
import oracle_monitor  # noqa: E402

DB_LOCK = threading.Lock()
AGENTS_LOCK = threading.Lock()
WAIT_LOCK = threading.Lock()
COOLDOWN_LOCK = threading.Lock()

AGENTS: dict[str, dict] = {}
PENDING_WAITS: dict[str, dict] = {}
LAST_ACTION_TS: dict[str, float] = {}
BACKFILL_RUNNING = False
BACKFILL_LOCK = threading.Lock()

PROBE_INTERVAL_SEC = int(os.environ.get("PROBE_INTERVAL_SEC", "900"))       # 15 min
SIGNUP_INTERVAL_SEC = int(os.environ.get("SIGNUP_INTERVAL_SEC", "10800"))   # 3 hours
RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "30"))
WEB_PASSWORD = os.environ.get("WEB_PASSWORD", "").strip()

GEO_RESOLVER = geo.GeoResolver(DATA_DIR)
HUB_TOKEN = ""


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    global HUB_TOKEN
    with DB_LOCK:
        conn = get_conn()
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS app_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                );
                CREATE TABLE IF NOT EXISTS regions (
                    region_key TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    area TEXT NOT NULL,
                    endpoint_host TEXT NOT NULL,
                    resolved_v4 TEXT DEFAULT '',
                    resolved_v6 TEXT DEFAULT '',
                    custom_v4 TEXT DEFAULT '',
                    custom_v6 TEXT DEFAULT '',
                    is_signup_available INTEGER DEFAULT 0,
                    tags TEXT DEFAULT '',
                    enabled INTEGER DEFAULT 1,
                    updated_at INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS probe_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    agent_id TEXT NOT NULL,
                    node_name TEXT NOT NULL,
                    region_key TEXT NOT NULL,
                    family INTEGER NOT NULL,
                    target_ip TEXT NOT NULL,
                    min_ms REAL,
                    median_ms REAL,
                    avg_ms REAL,
                    jitter_ms REAL,
                    loss_pct REAL NOT NULL,
                    error TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_probe_region_ts ON probe_results(region_key, ts DESC);
                CREATE INDEX IF NOT EXISTS idx_probe_ts ON probe_results(ts DESC);

                CREATE TABLE IF NOT EXISTS traceroute_cache (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    agent_id TEXT NOT NULL,
                    node_name TEXT NOT NULL,
                    region_key TEXT NOT NULL,
                    family INTEGER NOT NULL,
                    target_ip TEXT NOT NULL,
                    reached INTEGER DEFAULT 0,
                    elapsed_ms REAL DEFAULT 0,
                    route_tag TEXT DEFAULT '',
                    hops_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_trace_region_ts ON traceroute_cache(region_key, ts DESC);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    level TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT DEFAULT '',
                    acked INTEGER DEFAULT 0
                );
                """
            )
            # 初始化 HUB_TOKEN
            env_token = os.environ.get("HUB_TOKEN", "").strip()
            row = conn.execute("SELECT value FROM app_meta WHERE key='hub_token'").fetchone()
            if env_token:
                HUB_TOKEN = env_token
                conn.execute("INSERT OR REPLACE INTO app_meta(key, value) VALUES('hub_token', ?)", (HUB_TOKEN,))
            elif row and row["value"]:
                HUB_TOKEN = row["value"]
            else:
                HUB_TOKEN = secrets.token_hex(16)
                conn.execute("INSERT OR REPLACE INTO app_meta(key, value) VALUES('hub_token', ?)", (HUB_TOKEN,))

            # 初始化默认 signup_api_url
            row_api = conn.execute("SELECT value FROM app_meta WHERE key='signup_api_url'").fetchone()
            if not row_api:
                conn.execute(
                    "INSERT INTO app_meta(key, value) VALUES('signup_api_url', ?)",
                    (oracle_monitor.DEFAULT_SIGNUP_API,),
                )

            # 写入种子大区
            now = int(time.time())
            for rkey, (dname, area) in oracle_monitor.SEED_REGIONS.items():
                ep = f"objectstorage.{rkey}.oraclecloud.com"
                conn.execute(
                    """
                    INSERT OR IGNORE INTO regions(region_key, display_name, area, endpoint_host, updated_at)
                    VALUES(?, ?, ?, ?, ?)
                    """,
                    (rkey, dname, area, ep, now),
                )
            conn.commit()
        finally:
            conn.close()


def get_meta(key: str, default: str = "") -> str:
    with DB_LOCK:
        conn = get_conn()
        try:
            row = conn.execute("SELECT value FROM app_meta WHERE key=?", (key,)).fetchone()
            return row["value"] if row and row["value"] is not None else default
        finally:
            conn.close()


def set_meta(key: str, value: str) -> None:
    with DB_LOCK:
        conn = get_conn()
        try:
            conn.execute("INSERT OR REPLACE INTO app_meta(key, value) VALUES(?, ?)", (key, value))
            conn.commit()
        finally:
            conn.close()


def add_alert(level: str, title: str, detail: str = "") -> None:
    now = int(time.time())
    with DB_LOCK:
        conn = get_conn()
        try:
            conn.execute(
                "INSERT INTO alerts(ts, level, title, detail, acked) VALUES(?, ?, ?, ?, 0)",
                (now, level, title, detail),
            )
            conn.commit()
        finally:
            conn.close()

    # 优先使用已登录的飞书自建应用直接推送到最近对话的 chat_id；若未配置则回退到 Webhook
    notify_chat_id = os.environ.get("FEISHU_NOTIFY_CHAT_ID", "").strip() or get_meta("feishu_notify_chat_id", "")
    if level in ("success", "warn", "highlight") and notify_chat_id:
        try:
            if feishu_bot.send_alert_card(notify_chat_id, title, detail, level):
                return
        except Exception as exc:
            print(f"[!] Feishu app alert failed: {exc}", flush=True)

    feishu_val = os.environ.get("FEISHU_WEBHOOK", "").strip() or get_meta("feishu_webhook", "")
    webhook = os.environ.get("WEBHOOK_URL", "").strip() or get_meta("webhook_url", "")
    target_url = ""
    is_feishu = False

    if feishu_val:
        target_url = feishu_val if feishu_val.startswith("http") else f"https://open.feishu.cn/open-apis/bot/v2/hook/{feishu_val}"
        is_feishu = True
    elif webhook:
        target_url = webhook
        is_feishu = ("open.feishu.cn" in webhook or "larksuite.com" in webhook)

    if target_url and level in ("success", "warn", "highlight"):
        try:
            if is_feishu:
                template_color = "green" if level in ("highlight", "success") else ("orange" if level == "warn" else "blue")
                ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
                md_lines = [f"**详情**：{detail}" if detail else "**状态**：已触发监控告警", f"**时间**：{ts_str}"]
                body = {
                    "msg_type": "interactive",
                    "card": {
                        "config": {"wide_screen_mode": True},
                        "header": {
                            "template": template_color,
                            "title": {"tag": "plain_text", "content": f"🌐 Oracle Scanner · {title}"},
                        },
                        "elements": [
                            {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(md_lines)}},
                        ],
                    },
                }
            else:
                body = {"title": title, "text": f"{title}\n{detail}", "detail": detail}
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(target_url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=8)
        except Exception as exc:
            print(f"[!] Webhook send failed: {exc}", flush=True)


def sync_regions_and_dns() -> dict:
    """
    同步 Oracle public_ip_ranges.json 并解析每个区域 endpoint 的 IPv4/IPv6
    """
    discovered = 0
    try:
        pub = oracle_monitor.fetch_public_ip_ranges()
    except Exception as exc:
        pub = {}
        print(f"[!] fetch_public_ip_ranges failed: {exc}", flush=True)

    now = int(time.time())
    with DB_LOCK:
        conn = get_conn()
        try:
            for rkey in pub.keys():
                exists = conn.execute("SELECT 1 FROM regions WHERE region_key=?", (rkey,)).fetchone()
                if not exists:
                    area = oracle_monitor.guess_area(rkey)
                    ep = f"objectstorage.{rkey}.oraclecloud.com"
                    conn.execute(
                        """
                        INSERT INTO regions(region_key, display_name, area, endpoint_host, updated_at)
                        VALUES(?, ?, ?, ?, ?)
                        """,
                        (rkey, rkey, area, ep, now),
                    )
                    discovered += 1
            conn.commit()
            rows = conn.execute("SELECT region_key, area, endpoint_host, custom_v4, custom_v6 FROM regions WHERE enabled=1").fetchall()
        finally:
            conn.close()

    resolved_count = 0
    for row in rows:
        if row["area"] == "CUSTOM":
            in4 = (row["custom_v4"] or "").strip()
            in6 = (row["custom_v6"] or "").strip()
            # 兼容早期仅填了 endpoint_host 的自定义节点
            if not in4 and not in6 and row["endpoint_host"]:
                v4, v6 = oracle_monitor.resolve_endpoint_ips(row["endpoint_host"], "")
            else:
                v4 = oracle_monitor.resolve_single_family(in4, 4) if in4 else ""
                v6 = oracle_monitor.resolve_single_family(in6, 6) if in6 else ""
            with DB_LOCK:
                conn = get_conn()
                try:
                    conn.execute(
                        "UPDATE regions SET resolved_v4=?, resolved_v6=?, updated_at=? WHERE region_key=?",
                        (v4 or "", v6 or "", now, row["region_key"]),
                    )
                    conn.commit()
                finally:
                    conn.close()
            if v4 or v6:
                resolved_count += 1
            continue

        ep = row["endpoint_host"]
        v4, v6 = oracle_monitor.resolve_endpoint_ips(ep, row["region_key"])
        if v4 or v6:
            resolved_count += 1
        with DB_LOCK:
            conn = get_conn()
            try:
                conn.execute(
                    """
                    UPDATE regions
                    SET resolved_v4 = COALESCE(NULLIF(?, ''), resolved_v4),
                        resolved_v6 = COALESCE(NULLIF(?, ''), resolved_v6),
                        updated_at = ?
                    WHERE region_key = ?
                    """,
                    (v4 or "", v6 or "", now, row["region_key"]),
                )
                conn.commit()
            finally:
                conn.close()

    set_meta("last_ip_ranges_sync", str(now))
    return {"discovered": discovered, "resolved": resolved_count, "total": len(rows)}


def run_signup_check() -> dict:
    api_url = get_meta("signup_api_url", oracle_monitor.DEFAULT_SIGNUP_API)
    res = oracle_monitor.check_signup_regions(api_url)
    now = int(time.time())
    set_meta("last_signup_check", str(now))

    if not res["ok"]:
        if res.get("rate_limited"):
            print(f"[!] Signup API rate limited: {res.get('error')}", flush=True)
        else:
            add_alert("warn", "Oracle 注册区域接口异常", res.get("error", ""))
        return res

    if res.get("api_url") and res["api_url"] != api_url:
        set_meta("signup_api_url", res["api_url"])
        add_alert("info", "Oracle 注册接口已自动自愈更新", res.get("healed_msg", res["api_url"]))

    avail_keys = set()
    for item in res["regions"]:
        rid = item["id"].lower()
        rname = item["regionName"].lower()
        for k in (rid, rname):
            if k:
                avail_keys.add(k)

    # 比对历史集合
    prev_raw = get_meta("last_home_regions", "")
    prev_set = set(json.loads(prev_raw)) if prev_raw else set()
    if prev_set:
        added = sorted(avail_keys - prev_set)
        if added:
            add_alert(
                "highlight",
                f"Oracle 注册可用区新增: {', '.join(added)}",
                "检测到 signup-api 返回的可用 Home Region 列表有新增区域，可前往注册确认。",
            )

    if res.get("kulai_hits"):
        names = [f"{x['id']} ({x['regionName']})" for x in res["kulai_hits"]]
        add_alert("highlight", "发现马来西亚 Kulai 可注册!", ", ".join(names))

    set_meta("last_home_regions", json.dumps(sorted(avail_keys)))

    # 更新 regions 表中的 is_signup_available
    with DB_LOCK:
        conn = get_conn()
        try:
            all_rows = conn.execute("SELECT region_key, area FROM regions").fetchall()
            for row in all_rows:
                if row["area"] == "CUSTOM":
                    continue
                rk = row["region_key"].lower()
                # signup API 的 id 有时是 ap-tokyo-1 或缩写，做精确或前缀包含匹配
                matched = 1 if (rk in avail_keys or any(rk in ak or ak in rk for ak in avail_keys if len(ak) >= 5)) else 0
                conn.execute("UPDATE regions SET is_signup_available=? WHERE region_key=?", (matched, row["region_key"]))
            conn.commit()
        finally:
            conn.close()

    return res


def get_online_agents(role: str = "probe") -> list[dict]:
    now = time.time()
    out = []
    with AGENTS_LOCK:
        for ag in AGENTS.values():
            if now - ag["last_seen"] <= 45 and ag.get("role", "probe") == role:
                out.append(ag)
    return out


def get_return_agent_for_region(region_key: str, display_name: str = "") -> dict | None:
    targets = {region_key.strip().lower()}
    if display_name:
        targets.add(display_name.strip().lower())
    for ag in get_online_agents(role="return"):
        b = (ag.get("bind_region") or "").strip().lower()
        if b and b in targets:
            return ag
    return None


def _region_target_ips(r) -> tuple[str, str]:
    if r["area"] == "CUSTOM":
        return (r["resolved_v4"] or "").strip(), (r["resolved_v6"] or "").strip()
    return (r["custom_v4"] or r["resolved_v4"] or "").strip(), (r["custom_v6"] or r["resolved_v6"] or "").strip()


def build_ping_targets() -> list[dict]:
    targets = []
    with DB_LOCK:
        conn = get_conn()
        try:
            rows = conn.execute(
                """
                SELECT region_key, area, resolved_v4, resolved_v6, custom_v4, custom_v6
                FROM regions WHERE enabled=1
                """
            ).fetchall()
        finally:
            conn.close()

    for r in rows:
        ip4, ip6 = _region_target_ips(r)
        if ip4:
            targets.append({"region": r["region_key"], "ip": ip4, "family": 4, "port": 443})
        if ip6:
            targets.append({"region": r["region_key"], "ip": ip6, "family": 6, "port": 443})
    return targets


def dispatch_single_region_ping(region_key: str) -> None:
    online = get_online_agents()
    if not online:
        return
    with DB_LOCK:
        conn = get_conn()
        try:
            r = conn.execute(
                "SELECT region_key, area, resolved_v4, resolved_v6, custom_v4, custom_v6, enabled FROM regions WHERE region_key=?",
                (region_key,),
            ).fetchone()
        finally:
            conn.close()
    if not r or not r["enabled"]:
        return
    targets = []
    ip4, ip6 = _region_target_ips(r)
    if ip4:
        targets.append({"region": r["region_key"], "ip": ip4, "family": 4, "port": 443})
    if ip6:
        targets.append({"region": r["region_key"], "ip": ip6, "family": 6, "port": 443})
    if not targets:
        return
    batch_ts = int(time.time())
    for ag in online:
        tid = f"ping_{secrets.token_hex(6)}"
        ag["task_queue"].put({
            "task_id": tid,
            "type": "batch_ping",
            "batch_ts": batch_ts,
            "targets": targets,
            "rounds": 6,
            "timeout": 2.0,
            "concurrency": 2,
        })


def dispatch_batch_ping_to_all() -> dict:
    online = get_online_agents()
    if not online:
        return {"ok": False, "error": "当前无在线探针节点"}
    targets = build_ping_targets()
    if not targets:
        return {"ok": False, "error": "无可用测速目标 IP"}

    batch_ts = int(time.time())
    dispatched = []
    for ag in online:
        tid = f"ping_{secrets.token_hex(6)}"
        ag["task_queue"].put({
            "task_id": tid,
            "type": "batch_ping",
            "batch_ts": batch_ts,
            "targets": targets,
            "rounds": 6,
            "timeout": 2.0,
            "concurrency": 4,
        })
        dispatched.append({"node_name": ag["node_name"], "task_id": tid})
    set_meta("last_probe_dispatch", str(batch_ts))
    return {"ok": True, "dispatched": dispatched, "target_count": len(targets)}


def wait_for_task(task_id: str, timeout: float = 12.0) -> dict | None:
    ev = threading.Event()
    holder: dict = {"event": ev, "result": None}
    with WAIT_LOCK:
        PENDING_WAITS[task_id] = holder
    ev.wait(timeout=timeout)
    with WAIT_LOCK:
        PENDING_WAITS.pop(task_id, None)
    return holder["result"]


def execute_custom_probe(target: str, port: int = 443) -> dict:
    online = get_online_agents(role="probe")
    if not online:
        return {"ok": False, "error": "当前无在线探针"}
    tasks = []
    for ag in online:
        tid = f"cp_{secrets.token_hex(6)}"
        ag["task_queue"].put({
            "task_id": tid,
            "type": "custom_probe",
            "target": target,
            "port": port,
            "traceroute": True,
        })
        tasks.append((ag["node_name"], tid))

    results = {}
    threads = []

    def _wait_cp(nname: str, tid: str):
        res = wait_for_task(tid, timeout=15.0)
        results[nname] = res or {"ok": False, "error": "timeout"}

    for nname, tid in tasks:
        t = threading.Thread(target=_wait_cp, args=(nname, tid))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    return {"ok": True, "target": target, "port": port, "nodes": results}


def query_region_24h_stats(region_key: str) -> list[dict]:
    since = int(time.time() - 86400)
    with DB_LOCK:
        conn = get_conn()
        try:
            rows = conn.execute(
                """
                SELECT ts, node_name, family, median_ms, loss_pct
                FROM probe_results
                WHERE region_key = ? AND ts >= ?
                ORDER BY ts ASC
                """,
                (region_key, since),
            ).fetchall()
        finally:
            conn.close()

    buckets: dict[tuple[str, int], dict] = {}
    for r in rows:
        k = (r["node_name"], int(r["family"]))
        b = buckets.setdefault(k, {"rtts": [], "losses": [], "peak_rtts": []})
        b["losses"].append(float(r["loss_pct"] or 0.0))
        if r["median_ms"] is not None:
            ms = float(r["median_ms"])
            b["rtts"].append(ms)
            hr = time.localtime(r["ts"]).tm_hour
            if 20 <= hr <= 23:
                b["peak_rtts"].append(ms)

    out = []
    for (nname, fam), b in sorted(buckets.items()):
        rtts = b["rtts"]
        prtts = b["peak_rtts"]
        out.append({
            "node_name": nname,
            "family": fam,
            "min_ms": round(min(rtts), 1) if rtts else None,
            "avg_ms": round(sum(rtts) / len(rtts), 1) if rtts else None,
            "max_ms": round(max(rtts), 1) if rtts else None,
            "avg_loss": round(sum(b["losses"]) / len(b["losses"]), 1) if b["losses"] else 0.0,
            "peak_avg": round(sum(prtts) / len(prtts), 1) if prtts else None,
        })
    return out


def build_overview_payload() -> dict:
    now = time.time()
    with AGENTS_LOCK:
        agents_list = sorted(
            [
                {
                    "agent_id": a["agent_id"],
                    "node_name": a["node_name"],
                    "version": a["version"],
                    "arch": a["arch"],
                    "os": a["os"],
                    "use_mark": a["use_mark"],
                    "remote_ip": a["remote_ip"],
                    "public_v4": a.get("public_v4", ""),
                    "public_v6": a.get("public_v6", ""),
                    "last_seen": int(a["last_seen"]),
                    "online": (now - a["last_seen"]) <= 45,
                }
                for a in AGENTS.values()
                if a.get("role", "probe") == "probe"
            ],
            key=lambda x: x["node_name"],
        )
        return_agents = sorted(
            [
                {
                    "node_name": a["node_name"],
                    "bind_region": a.get("bind_region", ""),
                    "online": (now - a["last_seen"]) <= 45,
                }
                for a in AGENTS.values()
                if a.get("role") == "return"
            ],
            key=lambda x: x["node_name"],
        )

    with DB_LOCK:
        conn = get_conn()
        try:
            reg_rows = [dict(r) for r in conn.execute("SELECT * FROM regions ORDER BY area, region_key").fetchall()]
            latest_rows = conn.execute(
                """
                SELECT p.*
                FROM probe_results p
                INNER JOIN (
                    SELECT region_key, node_name, family, MAX(id) AS max_id
                    FROM probe_results
                    WHERE ts >= ?
                    GROUP BY region_key, node_name, family
                ) t ON p.id = t.max_id
                """,
                (int(now - 86400),),
            ).fetchall()
            trace_rows = conn.execute(
                """
                SELECT tr.region_key, tr.node_name, tr.family, tr.route_tag, tr.ts, tr.hops_json
                FROM traceroute_cache tr
                INNER JOIN (
                    SELECT region_key, node_name, family, MAX(id) AS max_id
                    FROM traceroute_cache
                    GROUP BY region_key, node_name, family
                ) t ON tr.id = t.max_id
                """
            ).fetchall()
            alerts = [
                dict(a)
                for a in conn.execute("SELECT * FROM alerts WHERE acked=0 ORDER BY id DESC LIMIT 20").fetchall()
            ]
        finally:
            conn.close()

    trace_map: dict[tuple[str, str, str], dict] = {}
    for tr in trace_rows:
        summary = ""
        try:
            hops = json.loads(tr["hops_json"] or "[]")
            segs = []
            for h in hops:
                if not h.get("ip") or h["ip"] == "*":
                    continue
                cname = h.get("country_name") or h.get("country") or ""
                org = (h.get("as_org") or "").split()[0] if h.get("as_org") else ""
                if h.get("asn") and h["asn"] in geo.KNOWN_ASN_LABELS:
                    org = geo.KNOWN_ASN_LABELS[h["asn"]]
                lbl = f"{cname}({org})" if (cname and org) else (cname or org)
                if lbl and (not segs or segs[-1] != lbl):
                    segs.append(lbl)
            if segs:
                summary = " → ".join(segs[:6]) + (f" ({len(hops)}跳)" if hops else "")
        except Exception:
            pass
        trace_map[(tr["region_key"], tr["node_name"], str(tr["family"]))] = {
            "route_tag": tr["route_tag"] or "",
            "route_summary": summary,
            "trace_ts": tr["ts"],
        }

    matrix: dict[str, dict] = {}
    for row in latest_rows:
        rk = row["region_key"]
        nn = row["node_name"]
        fam = str(row["family"])
        tinfo = trace_map.get((rk, nn, fam), {})
        matrix.setdefault(rk, {}).setdefault(nn, {})[fam] = {
            "ts": row["ts"],
            "ip": row["target_ip"],
            "min_ms": row["min_ms"],
            "median_ms": row["median_ms"],
            "avg_ms": row["avg_ms"],
            "jitter_ms": row["jitter_ms"],
            "loss_pct": row["loss_pct"],
            "error": row["error"],
            "route_tag": tinfo.get("route_tag", ""),
            "route_summary": tinfo.get("route_summary", ""),
            "trace_ts": tinfo.get("trace_ts", 0),
        }

    return {
        "ok": True,
        "hub_token": HUB_TOKEN,
        "geo_status": GEO_RESOLVER.status(),
        "last_probe_dispatch": int(get_meta("last_probe_dispatch", "0") or 0),
        "last_signup_check": int(get_meta("last_signup_check", "0") or 0),
        "agents": agents_list,
        "return_agents": return_agents,
        "regions": reg_rows,
        "matrix": matrix,
        "alerts": alerts,
    }


def run_backfill_worker(only_signup: bool = False) -> None:
    global BACKFILL_RUNNING
    try:
        online = get_online_agents()
        if not online:
            return
        with DB_LOCK:
            conn = get_conn()
            try:
                q = "SELECT region_key, area, is_signup_available, resolved_v4, resolved_v6, custom_v4, custom_v6 FROM regions WHERE enabled=1"
                if only_signup:
                    q += " AND (is_signup_available=1 OR area='CUSTOM')"
                # 优先跑 APAC / CUSTOM / NA，再跑其他大区
                reg_rows = conn.execute(q).fetchall()
                existing = set()
                for tr in conn.execute("SELECT DISTINCT region_key, node_name, family FROM traceroute_cache").fetchall():
                    existing.add((tr["region_key"], tr["node_name"], int(tr["family"])))
            finally:
                conn.close()

        area_rank = {"CUSTOM": 0, "APAC": 1, "NA": 2, "EU": 3, "MEA": 4, "SA": 5}
        sorted_regs = sorted(reg_rows, key=lambda r: (area_rank.get(r["area"], 9), r["region_key"]))

        for r in sorted_regs:
            rk = r["region_key"]
            for fam, ip in [
                (4, (r["custom_v4"] or r["resolved_v4"] or "").strip()),
                (6, (r["custom_v6"] or r["resolved_v6"] or "").strip()),
            ]:
                if not ip:
                    continue
                online_now = get_online_agents()
                missing_agents = [ag for ag in online_now if (rk, ag["node_name"], fam) not in existing]
                if not missing_agents:
                    continue
                waits = []
                for ag in missing_agents:
                    tid = f"bf_{secrets.token_hex(6)}"
                    ag["task_queue"].put({
                        "task_id": tid,
                        "type": "traceroute",
                        "region": rk,
                        "ip": ip,
                        "family": fam,
                        "port": 443,
                        "max_ttl": 24,
                        "timeout": 2.2,
                    })
                    waits.append((ag["node_name"], tid))
                for nname, tid in waits:
                    wait_for_task(tid, timeout=8.0)
                    existing.add((rk, nname, fam))
                # 温柔间隔，避免触发软路由 cnt_icmpflood
                time.sleep(1.5)
    finally:
        with BACKFILL_LOCK:
            BACKFILL_RUNNING = False


def scheduler_loop() -> None:
    time.sleep(3)
    # 启动初始化：检查 MMDB、同步 Region IP、首次检查 Signup API
    if not GEO_RESOLVER.status()["asn_ready"] or not GEO_RESOLVER.status()["country_ready"]:
        print("[*] GeoLite2 MMDB 未就绪，尝试后台下载...", flush=True)
        dl = geo.download_mmdb_files(DATA_DIR)
        print(f"[*] MMDB 下载结果: {dl}", flush=True)
        GEO_RESOLVER.reload()

    sync_regions_and_dns()
    run_signup_check()

    last_probe = 0.0
    last_signup = time.time()
    last_sync = time.time()

    while True:
        now = time.time()
        if now - last_probe >= PROBE_INTERVAL_SEC:
            if get_online_agents():
                dispatch_batch_ping_to_all()
                last_probe = now
        if now - last_signup >= SIGNUP_INTERVAL_SEC:
            run_signup_check()
            last_signup = now
        if now - last_sync >= 86400:
            sync_regions_and_dns()
            # 清理过期明细
            cutoff = int(now - RETENTION_DAYS * 86400)
            with DB_LOCK:
                conn = get_conn()
                try:
                    conn.execute("DELETE FROM probe_results WHERE ts < ?", (cutoff,))
                    conn.execute("DELETE FROM traceroute_cache WHERE ts < ?", (cutoff,))
                    conn.commit()
                finally:
                    conn.close()
            last_sync = now
        time.sleep(5)


class HubHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        ae = self.headers.get("Accept-Encoding", "")
        use_gzip = ("gzip" in ae) and (len(raw) > 1024)
        if use_gzip:
            raw = gzip.compress(raw, compresslevel=5)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        clen = int(self.headers.get("Content-Length", "0"))
        if clen <= 0:
            return {}
        raw = self.rfile.read(clen)
        return json.loads(raw.decode("utf-8"))

    def _check_agent_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if auth == f"Bearer {HUB_TOKEN}":
            return True
        self._send_json(401, {"ok": False, "error": "unauthorized"})
        return False

    def _check_web_auth(self) -> bool:
        if not WEB_PASSWORD:
            return True
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                _user, pwd = decoded.split(":", 1)
                if secrets.compare_digest(pwd, WEB_PASSWORD):
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Oracle Scanner"')
        self.send_header("Content-Length", "12")
        self.end_headers()
        self.wfile.write(b"Unauthorized")
        return False

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/agent/poll":
            if not self._check_agent_auth():
                return
            agent_id = (qs.get("agent_id") or [""])[0]
            with AGENTS_LOCK:
                ag = AGENTS.get(agent_id)
                if not ag:
                    self._send_json(404, {"ok": False, "error": "not_registered"})
                    return
                ag["last_seen"] = time.time()
                p4 = (qs.get("public_v4") or [""])[0].strip()
                p6 = (qs.get("public_v6") or [""])[0].strip()
                if p4:
                    ag["public_v4"] = p4
                if p6:
                    ag["public_v6"] = p6
                tq = ag["task_queue"]
            try:
                task = tq.get(timeout=25.0)
                self._send_json(200, {"ok": True, "task": task})
            except queue.Empty:
                with AGENTS_LOCK:
                    if agent_id in AGENTS:
                        AGENTS[agent_id]["last_seen"] = time.time()
                self._send_json(200, {"ok": True, "task": None})
            return

        if not self._check_web_auth():
            return

        if path == "/" or path == "/index.html":
            index_file = os.path.join(STATIC_DIR, "index.html")
            if not os.path.exists(index_file):
                self._send_json(404, {"error": "index.html missing"})
                return
            with open(index_file, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/overview":
            self._send_json(200, build_overview_payload())
            return

        if path == "/api/history":
            region = (qs.get("region") or [""])[0]
            hours = min(168, max(1, int((qs.get("hours") or ["24"])[0])))
            since = int(time.time() - hours * 3600)
            with DB_LOCK:
                conn = get_conn()
                try:
                    rows = [
                        dict(r)
                        for r in conn.execute(
                            """
                            SELECT ts, node_name, family, median_ms, min_ms, loss_pct
                            FROM probe_results
                            WHERE region_key = ? AND ts >= ?
                            ORDER BY ts ASC
                            """,
                            (region, since),
                        ).fetchall()
                    ]
                finally:
                    conn.close()
            self._send_json(200, {"ok": True, "region": region, "hours": hours, "series": rows})
            return

        if path == "/api/traceroute/cached":
            region = (qs.get("region") or [""])[0]
            family = int((qs.get("family") or ["4"])[0])
            ret_region = f"ret:{region}"
            with DB_LOCK:
                conn = get_conn()
                try:
                    rows = conn.execute(
                        """
                        SELECT tr.*
                        FROM traceroute_cache tr
                        INNER JOIN (
                            SELECT node_name, MAX(id) AS max_id
                            FROM traceroute_cache
                            WHERE region_key = ? AND family = ?
                            GROUP BY node_name
                        ) t ON tr.id = t.max_id
                        ORDER BY tr.node_name
                        """,
                        (region, family),
                    ).fetchall()
                    ret_rows = conn.execute(
                        """
                        SELECT tr.*
                        FROM traceroute_cache tr
                        INNER JOIN (
                            SELECT target_ip, MAX(id) AS max_id
                            FROM traceroute_cache
                            WHERE region_key = ? AND family = ?
                            GROUP BY target_ip
                        ) t ON tr.id = t.max_id
                        ORDER BY tr.id DESC
                        """,
                        (ret_region, family),
                    ).fetchall()
                finally:
                    conn.close()
            nodes = {}
            for r in rows:
                nodes[r["node_name"]] = {
                    "ok": True,
                    "result": {
                        "ip": r["target_ip"],
                        "family": r["family"],
                        "reached": bool(r["reached"]),
                        "elapsed_ms": r["elapsed_ms"],
                        "route_tag": r["route_tag"],
                        "ts": r["ts"],
                        "hops": json.loads(r["hops_json"] or "[]"),
                    },
                }
            # 将缓存的回程按 probe 节点的公网 IP 映射回 "回程Agent → 软路由名"
            ip_to_probe_name = {}
            for ag in get_online_agents(role="probe"):
                if ag.get("public_v4"):
                    ip_to_probe_name[ag["public_v4"]] = ag["node_name"]
                if ag.get("public_v6"):
                    ip_to_probe_name[ag["public_v6"]] = ag["node_name"]
            return_nodes = {}
            return_from = ""
            for r in ret_rows:
                return_from = r["node_name"]
                pname = ip_to_probe_name.get(r["target_ip"], r["target_ip"])
                label = f"{r['node_name']} → {pname}"
                if label in return_nodes:
                    continue
                return_nodes[label] = {
                    "ok": True,
                    "result": {
                        "ip": r["target_ip"],
                        "family": r["family"],
                        "reached": bool(r["reached"]),
                        "elapsed_ms": r["elapsed_ms"],
                        "route_tag": r["route_tag"],
                        "ts": r["ts"],
                        "hops": json.loads(r["hops_json"] or "[]"),
                    },
                }
            self._send_json(200, {
                "ok": True,
                "region": region,
                "family": family,
                "nodes": nodes,
                "return_from": return_from,
                "return_nodes": return_nodes,
            })
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path

        if path == "/api/agent/register":
            if not self._check_agent_auth():
                return
            body = self._read_json()
            agent_id = str(body.get("agent_id") or "").strip()
            node_name = str(body.get("node_name") or agent_id).strip()
            if not agent_id:
                self._send_json(400, {"ok": False, "error": "missing agent_id"})
                return
            with AGENTS_LOCK:
                existing = AGENTS.get(agent_id)
                tq = existing["task_queue"] if existing else queue.Queue()
                AGENTS[agent_id] = {
                    "agent_id": agent_id,
                    "node_name": node_name,
                    "role": str(body.get("role") or "probe").strip().lower(),
                    "bind_region": str(body.get("bind_region") or "").strip(),
                    "public_v4": str(body.get("public_v4") or "").strip(),
                    "public_v6": str(body.get("public_v6") or "").strip(),
                    "return_port": int(body.get("return_port") or 443),
                    "version": body.get("version", ""),
                    "arch": body.get("arch", ""),
                    "os": body.get("os", ""),
                    "use_mark": bool(body.get("use_mark", True)),
                    "remote_ip": self.client_address[0],
                    "last_seen": time.time(),
                    "task_queue": tq,
                }
            print(f"[+] Agent registered: {node_name} (role={AGENTS[agent_id]['role']}, {agent_id}) from {self.client_address[0]}", flush=True)
            self._send_json(200, {"ok": True})
            return

        if path == "/api/agent/report":
            if not self._check_agent_auth():
                return
            body = self._read_json()
            agent_id = body.get("agent_id", "")
            node_name = body.get("node_name", "")
            task_id = body.get("task_id", "")
            ttype = body.get("type", "")
            now = int(time.time())

            with AGENTS_LOCK:
                if agent_id in AGENTS:
                    AGENTS[agent_id]["last_seen"] = time.time()

            if ttype == "batch_ping" and body.get("ok"):
                rows = body.get("results", [])
                row_ts = int(body.get("batch_ts") or now)
                with DB_LOCK:
                    conn = get_conn()
                    try:
                        conn.executemany(
                            """
                            INSERT INTO probe_results(
                                ts, agent_id, node_name, region_key, family, target_ip,
                                min_ms, median_ms, avg_ms, jitter_ms, loss_pct, error
                            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    row_ts, agent_id, node_name, r.get("region", ""),
                                    int(r.get("family", 4)), r.get("ip", ""),
                                    r.get("min_ms"), r.get("median_ms"), r.get("avg_ms"),
                                    r.get("jitter_ms"), float(r.get("loss_pct", 100.0)),
                                    r.get("error", ""),
                                )
                                for r in rows
                            ],
                        )
                        conn.commit()
                    finally:
                        conn.close()

            elif ttype == "traceroute" and body.get("ok"):
                tr = body.get("result", {})
                rkey = body.get("region", "")
                is_ret = bool(rkey.startswith("ret:"))
                hops, rtag = GEO_RESOLVER.enrich_hops(tr.get("hops", []), rkey, is_return=is_ret)
                tr["hops"] = hops
                tr["route_tag"] = rtag
                body["result"] = tr
                with DB_LOCK:
                    conn = get_conn()
                    try:
                        conn.execute(
                            """
                            INSERT INTO traceroute_cache(
                                ts, agent_id, node_name, region_key, family, target_ip,
                                reached, elapsed_ms, route_tag, hops_json
                            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                now, agent_id, node_name, rkey, int(tr.get("family", 4)),
                                tr.get("ip", ""), 1 if tr.get("reached") else 0,
                                float(tr.get("elapsed_ms", 0)), rtag, json.dumps(hops, ensure_ascii=False),
                            ),
                        )
                        conn.commit()
                    finally:
                        conn.close()

            elif ttype == "custom_probe" and body.get("ok"):
                if body.get("trace_v4"):
                    hops4, tag4 = GEO_RESOLVER.enrich_hops(body["trace_v4"].get("hops", []))
                    body["trace_v4"]["hops"] = hops4
                    body["trace_v4"]["route_tag"] = tag4
                if body.get("trace_v6"):
                    hops6, tag6 = GEO_RESOLVER.enrich_hops(body["trace_v6"].get("hops", []))
                    body["trace_v6"]["hops"] = hops6
                    body["trace_v6"]["route_tag"] = tag6

            with WAIT_LOCK:
                holder = PENDING_WAITS.get(task_id)
                if holder:
                    holder["result"] = body
                    holder["event"].set()

            self._send_json(200, {"ok": True})
            return

        if not self._check_web_auth():
            return

        body = self._read_json()

        if path == "/api/probe/now":
            with COOLDOWN_LOCK:
                last = LAST_ACTION_TS.get("probe_now", 0.0)
                if time.time() - last < 20.0:
                    self._send_json(429, {"ok": False, "error": "操作太频繁，请 20 秒后再试"})
                    return
                LAST_ACTION_TS["probe_now"] = time.time()
            self._send_json(200, dispatch_batch_ping_to_all())
            return

        if path == "/api/traceroute":
            region = str(body.get("region", "")).strip()
            family = int(body.get("family", 4))
            custom_ip = str(body.get("ip", "")).strip()

            display_name = ""
            if not custom_ip and region:
                with DB_LOCK:
                    conn = get_conn()
                    try:
                        r = conn.execute("SELECT * FROM regions WHERE region_key=?", (region,)).fetchone()
                    finally:
                        conn.close()
                if r:
                    display_name = r["display_name"]
                    ip4, ip6 = _region_target_ips(r)
                    custom_ip = ip6 if family == 6 else ip4

            if not custom_ip:
                self._send_json(400, {"ok": False, "error": f"该区域暂无可用 IPv{family} 地址"})
                return

            online = get_online_agents(role="probe")
            if not online:
                self._send_json(400, {"ok": False, "error": "当前无在线探针"})
                return

            # 并发向所有在线探针发起去程 Traceroute，若绑定了回程 Agent 则同时发起回程 Traceroute
            tasks = []
            for ag in online:
                tid = f"tr_{secrets.token_hex(6)}"
                ag["task_queue"].put({
                    "task_id": tid,
                    "type": "traceroute",
                    "region": region,
                    "ip": custom_ip,
                    "family": family,
                    "port": 443,
                    "max_ttl": 24,
                    "timeout": 2.2,
                })
                tasks.append(("out", ag["node_name"], tid))

            ret_agent = get_return_agent_for_region(region, display_name) if region else None
            return_from = ret_agent["node_name"] if ret_agent else ""
            if ret_agent:
                for ag in online:
                    home_ip = ag.get("public_v6") if family == 6 else ag.get("public_v4")
                    if not home_ip:
                        continue
                    tid_r = f"ret_{secrets.token_hex(6)}"
                    ret_agent["task_queue"].put({
                        "task_id": tid_r,
                        "type": "traceroute",
                        "region": f"ret:{region}",
                        "ip": home_ip,
                        "family": family,
                        "port": int(ag.get("return_port") or 443),
                        "max_ttl": 24,
                        "timeout": 2.2,
                    })
                    tasks.append(("ret", f"{return_from} → {ag['node_name']}", tid_r))

            results = {}
            return_results = {}
            threads = []

            def _wait(kind: str, nname: str, tid: str):
                res = wait_for_task(tid, timeout=10.0)
                if kind == "ret":
                    return_results[nname] = res or {"ok": False, "error": "timeout"}
                else:
                    results[nname] = res or {"ok": False, "error": "timeout"}

            for kind, nname, tid in tasks:
                t = threading.Thread(target=_wait, args=(kind, nname, tid))
                t.start()
                threads.append(t)
            for t in threads:
                t.join()

            self._send_json(200, {
                "ok": True,
                "region": region,
                "family": family,
                "ip": custom_ip,
                "nodes": results,
                "return_from": return_from,
                "return_nodes": return_results,
            })
            return

        if path == "/api/traceroute/backfill":
            global BACKFILL_RUNNING
            only_signup = bool(body.get("only_signup", False))
            with BACKFILL_LOCK:
                if BACKFILL_RUNNING:
                    self._send_json(200, {"ok": True, "already_running": True, "message": "路由标签后台补全已在运行中"})
                    return
                BACKFILL_RUNNING = True
            t = threading.Thread(target=run_backfill_worker, args=(only_signup,), daemon=True)
            t.start()
            self._send_json(200, {"ok": True, "started": True, "message": "已启动后台温和补全（每2秒1组，不触发ICMP限流），请稍候刷新查看"})
            return

        if path == "/api/custom_probe":
            target = str(body.get("target", "")).strip()
            port = int(body.get("port", 443))
            if not target:
                self._send_json(400, {"ok": False, "error": "请输入 IP 或域名"})
                return
            res = execute_custom_probe(target, port)
            if not res.get("ok"):
                self._send_json(400, res)
                return
            self._send_json(200, res)
            return

        if path == "/api/region/update":
            rkey = str(body.get("region_key", "")).strip()
            if not rkey:
                self._send_json(400, {"ok": False, "error": "missing region_key"})
                return
            now = int(time.time())
            with DB_LOCK:
                conn = get_conn()
                try:
                    row = conn.execute("SELECT area FROM regions WHERE region_key=?", (rkey,)).fetchone()
                    if row and row["area"] == "CUSTOM" and ("display_name" in body or "custom_v4" in body or "custom_v6" in body):
                        dname = str(body.get("display_name", "")).strip()
                        in4 = str(body.get("custom_v4", "")).strip()
                        in6 = str(body.get("custom_v6", "")).strip()
                        v4 = oracle_monitor.resolve_single_family(in4, 4) if in4 else ""
                        v6 = oracle_monitor.resolve_single_family(in6, 6) if in6 else ""
                        ep_disp = in4 if (in4 and in4 == in6) else " / ".join(x for x in (in4, in6) if x)
                        conn.execute(
                            """
                            UPDATE regions
                            SET display_name=?, endpoint_host=?, custom_v4=?, custom_v6=?,
                                resolved_v4=?, resolved_v6=?, tags=?, enabled=?, updated_at=?
                            WHERE region_key=?
                            """,
                            (
                                dname or rkey,
                                ep_disp,
                                in4,
                                in6,
                                v4 or "",
                                v6 or "",
                                str(body.get("tags", "")).strip(),
                                1 if body.get("enabled", True) else 0,
                                now,
                                rkey,
                            ),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE regions
                            SET custom_v4=?, custom_v6=?, tags=?, enabled=?, updated_at=?
                            WHERE region_key=?
                            """,
                            (
                                str(body.get("custom_v4", "")).strip(),
                                str(body.get("custom_v6", "")).strip(),
                                str(body.get("tags", "")).strip(),
                                1 if body.get("enabled", True) else 0,
                                now,
                                rkey,
                            ),
                        )
                    conn.commit()
                finally:
                    conn.close()
            dispatch_single_region_ping(rkey)
            self._send_json(200, {"ok": True})
            return

        if path == "/api/region/add_custom":
            name = str(body.get("name", "")).strip()
            in4 = str(body.get("custom_v4", "")).strip()
            in6 = str(body.get("custom_v6", "")).strip()
            tags = str(body.get("tags", "")).strip()
            if not name or (not in4 and not in6):
                self._send_json(400, {"ok": False, "error": "请填写名称，并至少填写 IPv4 或 IPv6 其中一项"})
                return
            rkey = f"custom_{secrets.token_hex(4)}"
            v4 = oracle_monitor.resolve_single_family(in4, 4) if in4 else ""
            v6 = oracle_monitor.resolve_single_family(in6, 6) if in6 else ""
            ep_disp = " / ".join(x for x in (in4, in6) if x)
            now = int(time.time())
            with DB_LOCK:
                conn = get_conn()
                try:
                    conn.execute(
                        """
                        INSERT INTO regions(
                            region_key, display_name, area, endpoint_host,
                            custom_v4, custom_v6, resolved_v4, resolved_v6,
                            is_signup_available, tags, enabled, updated_at
                        ) VALUES(?, ?, 'CUSTOM', ?, ?, ?, ?, ?, 0, ?, 1, ?)
                        """,
                        (rkey, name, ep_disp, in4, in6, v4 or "", v6 or "", tags or "自定义", now),
                    )
                    conn.commit()
                finally:
                    conn.close()
            dispatch_single_region_ping(rkey)
            self._send_json(200, {"ok": True, "region_key": rkey, "resolved_v4": v4, "resolved_v6": v6})
            return

        if path == "/api/region/delete_custom":
            rkey = str(body.get("region_key", "")).strip()
            if not rkey.startswith("custom_"):
                self._send_json(400, {"ok": False, "error": "仅支持删除自定义服务器"})
                return
            with DB_LOCK:
                conn = get_conn()
                try:
                    conn.execute("DELETE FROM regions WHERE region_key=? AND area='CUSTOM'", (rkey,))
                    conn.execute("DELETE FROM probe_results WHERE region_key=?", (rkey,))
                    conn.execute("DELETE FROM traceroute_cache WHERE region_key=?", (rkey,))
                    conn.commit()
                finally:
                    conn.close()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/oracle/check_signup":
            with COOLDOWN_LOCK:
                last = LAST_ACTION_TS.get("signup_check", 0.0)
                if time.time() - last < 60.0:
                    self._send_json(429, {"ok": False, "error": "Oracle 注册接口有频控限制，请 60 秒后再试"})
                    return
                LAST_ACTION_TS["signup_check"] = time.time()
            self._send_json(200, run_signup_check())
            return

        if path == "/api/alerts/ack":
            aid = body.get("id")
            with DB_LOCK:
                conn = get_conn()
                try:
                    if aid:
                        conn.execute("UPDATE alerts SET acked=1 WHERE id=?", (int(aid),))
                    else:
                        conn.execute("UPDATE alerts SET acked=1")
                    conn.commit()
                finally:
                    conn.close()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/mmdb/download":
            dl = geo.download_mmdb_files(DATA_DIR)
            st = GEO_RESOLVER.reload()
            self._send_json(200, {"ok": True, "download": dl, "status": st})
            return

        self._send_json(404, {"error": "not_found"})


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8089"))
    init_db()
    print(f"[*] Oracle Scanner Hub starting on 0.0.0.0:{port}", flush=True)
    print(f"[*] HUB_TOKEN: {HUB_TOKEN}", flush=True)
    print(f"[*] GeoIP status: {GEO_RESOLVER.status()}", flush=True)

    t = threading.Thread(target=scheduler_loop, daemon=True)
    t.start()

    feishu_bot.start_bot_thread({
        "get_overview": build_overview_payload,
        "dispatch_ping": dispatch_batch_ping_to_all,
        "run_signup": run_signup_check,
        "run_custom_probe": execute_custom_probe,
        "query_region_24h": query_region_24h_stats,
        "set_notify_chat": lambda cid: set_meta("feishu_notify_chat_id", cid),
    })

    srv = ThreadingHTTPServer(("0.0.0.0", port), HubHandler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        GEO_RESOLVER.close()


if __name__ == "__main__":
    main()
