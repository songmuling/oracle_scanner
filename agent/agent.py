#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Oracle Scanner Agent - 分布式双栈探针客户端 (Nezha 长轮询架构)
- 主动连接 Hub（无需软路由开放任何入站端口）
- 探测流量强制带 SO_MARK=0xff 绕过 passwall，走物理宽带直连
- 纯 Python 3 标准库，零外部依赖
"""

import argparse
import ipaddress
import json
import os
import platform
import signal
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

import prober  # noqa: E402

AGENT_VERSION = "1.0.0"
STOP_EVENT = threading.Event()
PING_LOCK = threading.Lock()
TRACE_LOCK = threading.Lock()

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def get_or_create_agent_uuid() -> str:
    uuid_file = os.path.join(SCRIPT_DIR, ".agent_uuid")
    if os.path.exists(uuid_file):
        try:
            with open(uuid_file, "r", encoding="utf-8") as f:
                val = f.read().strip()
                if len(val) >= 8:
                    return val
        except OSError:
            pass
    new_uuid = f"probe_{uuid.uuid4().hex[:12]}"
    try:
        with open(uuid_file, "w", encoding="utf-8") as f:
            f.write(new_uuid)
    except OSError:
        pass
    return new_uuid


def http_json(url: str, token: str, payload: dict | None = None, timeout: float = 35.0) -> dict:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": f"OracleScannerAgent/{AGENT_VERSION}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
        body = resp.read().decode("utf-8")
        return json.loads(body) if body else {}


def is_ip(val: str) -> bool:
    try:
        ipaddress.ip_address(val.strip())
        return True
    except ValueError:
        return False


def handle_task(hub_url: str, token: str, agent_id: str, node_name: str,
                use_mark: bool, task: dict) -> None:
    task_id = task.get("task_id", "")
    task_type = task.get("type", "")
    started_at = time.time()

    is_interactive = task_type in ("traceroute", "custom_probe")
    lock = TRACE_LOCK if is_interactive else PING_LOCK
    acquired = lock.acquire(timeout=6.0) if is_interactive else lock.acquire(blocking=False)
    if not acquired:
        try:
            http_json(f"{hub_url}/api/agent/report", token, {
                "agent_id": agent_id,
                "node_name": node_name,
                "task_id": task_id,
                "type": task_type,
                "ok": False,
                "error": "agent_busy",
            }, timeout=15.0)
        except Exception:
            pass
        return

    try:
        if task_type == "batch_ping":
            targets = task.get("targets", [])
            rounds = int(task.get("rounds", 6))
            timeout = float(task.get("timeout", 2.0))
            concurrency = int(task.get("concurrency", 4))
            results = prober.probe_batch_ping(
                targets, rounds=rounds, timeout=timeout,
                concurrency=concurrency, use_mark=use_mark
            )
            payload = {
                "agent_id": agent_id,
                "node_name": node_name,
                "task_id": task_id,
                "type": task_type,
                "batch_ts": task.get("batch_ts"),
                "ok": True,
                "elapsed_ms": round((time.time() - started_at) * 1000.0, 1),
                "results": results,
            }

        elif task_type == "traceroute":
            ip = str(task.get("ip", "")).strip()
            family = int(task.get("family", 4))
            port = int(task.get("port", 443))
            max_ttl = int(task.get("max_ttl", 24))
            timeout = float(task.get("timeout", 2.2))

            if ip and not is_ip(ip):
                qtype = 28 if family == 6 else 1
                resolved = prober.resolve_dns_direct(ip, qtype=qtype, use_mark=use_mark)
                ip = resolved[0] if resolved else ""

            if not ip:
                res = {"ip": task.get("ip", ""), "family": family, "error": "dns_resolve_failed", "hops": [], "reached": False}
            else:
                res = prober.probe_traceroute(
                    ip, family=family, port=port, max_ttl=max_ttl,
                    timeout=timeout, use_mark=use_mark
                )
            payload = {
                "agent_id": agent_id,
                "node_name": node_name,
                "task_id": task_id,
                "type": task_type,
                "region": task.get("region", ""),
                "ok": True,
                "result": res,
            }

        elif task_type == "custom_probe":
            target = str(task.get("target", "")).strip()
            port = int(task.get("port", 443))
            do_trace = bool(task.get("traceroute", True))
            resolved_v4: str | None = None
            resolved_v6: str | None = None

            if is_ip(target):
                addr = ipaddress.ip_address(target)
                if addr.version == 4:
                    resolved_v4 = str(addr)
                else:
                    resolved_v6 = str(addr)
            else:
                ips_v4 = prober.resolve_dns_direct(target, qtype=1, use_mark=use_mark)
                ips_v6 = prober.resolve_dns_direct(target, qtype=28, use_mark=use_mark)
                resolved_v4 = ips_v4[0] if ips_v4 else None
                resolved_v6 = ips_v6[0] if ips_v6 else None

            ping_targets = []
            if resolved_v4:
                ping_targets.append({"region": "custom", "ip": resolved_v4, "family": 4, "port": port})
            if resolved_v6:
                ping_targets.append({"region": "custom", "ip": resolved_v6, "family": 6, "port": port})

            ping_res = prober.probe_batch_ping(ping_targets, rounds=6, timeout=2.0, concurrency=2, use_mark=use_mark) if ping_targets else []
            trace_v4 = prober.probe_traceroute(resolved_v4, family=4, port=port, use_mark=use_mark) if (do_trace and resolved_v4) else None
            trace_v6 = prober.probe_traceroute(resolved_v6, family=6, port=port, use_mark=use_mark) if (do_trace and resolved_v6) else None

            payload = {
                "agent_id": agent_id,
                "node_name": node_name,
                "task_id": task_id,
                "type": task_type,
                "ok": True,
                "target": target,
                "resolved_v4": resolved_v4,
                "resolved_v6": resolved_v6,
                "pings": ping_res,
                "trace_v4": trace_v4,
                "trace_v6": trace_v6,
            }
        else:
            payload = {
                "agent_id": agent_id,
                "node_name": node_name,
                "task_id": task_id,
                "type": task_type,
                "ok": False,
                "error": f"unknown_task_type: {task_type}",
            }

        http_json(f"{hub_url}/api/agent/report", token, payload, timeout=20.0)
    except Exception as exc:
        print(f"[!] Task {task_id} ({task_type}) failed: {exc}", flush=True)
        try:
            http_json(f"{hub_url}/api/agent/report", token, {
                "agent_id": agent_id,
                "node_name": node_name,
                "task_id": task_id,
                "type": task_type,
                "ok": False,
                "error": str(exc),
            }, timeout=10.0)
        except Exception:
            pass
    finally:
        lock.release()


def main() -> None:
    parser = argparse.ArgumentParser(description="Oracle Scanner Probe Agent")
    parser.add_argument("--hub", default=os.environ.get("HUB_URL", "http://127.0.0.1:8089"), help="Hub URL")
    parser.add_argument("--token", default=os.environ.get("HUB_TOKEN", ""), help="Hub Auth Token")
    parser.add_argument("--name", default=os.environ.get("NODE_ID", platform.node() or "Probe-Node"), help="Node display name")
    parser.add_argument("--role", default=os.environ.get("AGENT_ROLE", "probe"), help="Agent role: probe or return")
    parser.add_argument("--bind", default=os.environ.get("BIND_REGION", ""), help="Bound region_key or display_name for return agent")
    parser.add_argument("--return-port", type=int, default=int(os.environ.get("RETURN_PORT", "443") or 443), help="Port on this probe node for return traceroute")
    parser.add_argument("--no-mark", action="store_true", help="Disable SO_MARK=0xff")
    args = parser.parse_args()

    hub_url = args.hub.rstrip("/")
    token = args.token.strip()
    node_name = args.name.strip()
    role = args.role.strip().lower()
    if role not in ("probe", "return"):
        role = "probe"
    bind_region = args.bind.strip()
    return_port = int(args.return_port or 443)
    env_mark = os.environ.get("USE_MARK", "1").strip().lower()
    use_mark = (not args.no_mark) and (env_mark not in ("0", "false", "no"))
    agent_id = get_or_create_agent_uuid()

    public_ips = {"v4": "", "v6": "", "ts": 0.0}

    def refresh_public_ips() -> None:
        if role != "probe":
            return
        now_t = time.time()
        if now_t - public_ips["ts"] < 900 and (public_ips["v4"] or public_ips["v6"]):
            return
        v4 = prober.get_public_ip(4, use_mark=use_mark)
        v6 = prober.get_public_ip(6, use_mark=use_mark)
        if v4:
            public_ips["v4"] = v4
        if v6:
            public_ips["v6"] = v6
        public_ips["ts"] = now_t

    def _sig_handler(_signum, _frame):
        STOP_EVENT.set()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    print(f"[*] Oracle Scanner Agent v{AGENT_VERSION} starting...", flush=True)
    print(f"[*] Node: {node_name} ({agent_id}) | Role: {role} | Hub: {hub_url} | SO_MARK=0xff: {use_mark}", flush=True)
    if role == "probe":
        refresh_public_ips()
        print(f"[*] Public IPs: v4={public_ips['v4'] or '-'} | v6={public_ips['v6'] or '-'}", flush=True)

    registered = False
    while not STOP_EVENT.is_set():
        refresh_public_ips()
        if not registered:
            try:
                res = http_json(f"{hub_url}/api/agent/register", token, {
                    "agent_id": agent_id,
                    "node_name": node_name,
                    "role": role,
                    "bind_region": bind_region,
                    "public_v4": public_ips["v4"],
                    "public_v6": public_ips["v6"],
                    "return_port": return_port,
                    "version": AGENT_VERSION,
                    "arch": platform.machine(),
                    "os": platform.system(),
                    "use_mark": use_mark,
                }, timeout=10.0)
                if res.get("ok"):
                    registered = True
                    print(f"[+] Registered to Hub successfully.", flush=True)
                else:
                    print(f"[!] Register rejected: {res}", flush=True)
                    STOP_EVENT.wait(5)
                    continue
            except Exception as exc:
                print(f"[!] Register failed: {exc}, retrying in 5s...", flush=True)
                STOP_EVENT.wait(5)
                continue

        try:
            q = urllib.parse.urlencode({
                "agent_id": agent_id,
                "node_name": node_name,
                "public_v4": public_ips["v4"],
                "public_v6": public_ips["v6"],
            })
            poll_res = http_json(f"{hub_url}/api/agent/poll?{q}", token, payload=None, timeout=32.0)
            task = poll_res.get("task")
            if task:
                print(f"[>] Received task {task.get('task_id')} ({task.get('type')})", flush=True)
                t = threading.Thread(
                    target=handle_task,
                    args=(hub_url, token, agent_id, node_name, use_mark, task),
                    daemon=True,
                )
                t.start()
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                print(f"[!] Auth error HTTP {exc.code}, check HUB_TOKEN!", flush=True)
                STOP_EVENT.wait(10)
            elif exc.code == 404:
                registered = False
                STOP_EVENT.wait(2)
            else:
                print(f"[!] Poll HTTP {exc.code}, retrying in 3s...", flush=True)
                STOP_EVENT.wait(3)
        except Exception as exc:
            print(f"[!] Poll error: {exc}, retrying in 3s...", flush=True)
            STOP_EVENT.wait(3)

    print("[*] Agent stopped.", flush=True)


if __name__ == "__main__":
    main()
