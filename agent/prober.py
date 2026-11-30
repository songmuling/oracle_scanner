#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Oracle Scanner Prober - 双栈直连探测器
- 强制使用 SO_MARK = 0xff (255) 绕过软路由 passwall 等透明代理，100% 走物理宽带直连出境
- 支持 IPv4 / IPv6 TCP 443 并发测速（最低/中位数/平均/抖动/丢包率）
- 支持 IPv4 / IPv6 并发非阻塞 TCP Traceroute（~2 秒完成 24 跳，精确匹配内层目的 IP + 源端口）
- 支持通过 223.5.5.5 (带 SO_MARK=0xff) 直连解析域名 A/AAAA 记录
- 纯 Python 3 标准库实现，零外部依赖
"""

import errno
import ipaddress
import random
import select
import socket
import statistics
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

SO_MARK_OPT = getattr(socket, "SO_MARK", 36)
SO_MARK_VAL = 0xFF  # 255 -> 命中 nftables meta mark 0x000000ff return


def apply_so_mark(sock: socket.socket, use_mark: bool = True) -> None:
    if not use_mark:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, SO_MARK_OPT, SO_MARK_VAL)
    except OSError:
        # 非 root 或非 Linux 环境（如 Windows 本地调试）忽略
        pass


def set_linger_rst(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass


def get_public_ip(family: int = 4, use_mark: bool = True, timeout: float = 3.0) -> str:
    """
    通过带 SO_MARK=0xff 的直连 Socket 获取本机真实公网出口 IPv4 / IPv6
    """
    hosts = ["4.ident.me", "api4.ipify.org"] if family == 4 else ["6.ident.me", "api6.ipify.org"]
    qtype = 28 if family == 6 else 1
    af = socket.AF_INET6 if family == 6 else socket.AF_INET

    for host in hosts:
        ips = resolve_dns_direct(host, qtype=qtype, timeout=2.0, use_mark=use_mark)
        if not ips:
            continue
        sock = socket.socket(af, socket.SOCK_STREAM)
        apply_so_mark(sock, use_mark)
        sock.settimeout(timeout)
        try:
            addr = (ips[0], 80, 0, 0) if family == 6 else (ips[0], 80)
            sock.connect(addr)
            req = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: OracleScanner/1.0\r\n\r\n".encode("ascii")
            sock.sendall(req)
            chunks = []
            while True:
                data = sock.recv(512)
                if not data:
                    break
                chunks.append(data)
            raw = b"".join(chunks).decode("utf-8", errors="replace")
            body = raw.split("\r\n\r\n", 1)[-1].strip()
            addr_obj = ipaddress.ip_address(body)
            if addr_obj.version == family:
                return str(addr_obj)
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return ""


def resolve_dns_direct(domain: str, qtype: int = 1, dns_server: str = "223.5.5.5",
                       timeout: float = 2.0, use_mark: bool = True) -> list[str]:
    """
    使用 UDP 直连指定 DNS（默认 223.5.5.5，带 SO_MARK=0xff）解析 A(1) 或 AAAA(28) 记录
    """
    txid = random.randint(0, 65535)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in domain.strip(".").split(".")
        if part
    ) + b"\x00"
    packet = header + qname + struct.pack("!HH", qtype, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    apply_so_mark(sock, use_mark)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (dns_server, 53))
        resp, _ = sock.recvfrom(2048)
    except OSError:
        return []
    finally:
        sock.close()

    if len(resp) < 12 or struct.unpack("!H", resp[:2])[0] != txid:
        return []

    qdcount, ancount = struct.unpack("!HH", resp[4:8])
    offset = 12

    def skip_name(buf: bytes, pos: int) -> int:
        while pos < len(buf):
            length = buf[pos]
            if length == 0:
                return pos + 1
            if (length & 0xC0) == 0xC0:
                return pos + 2
            pos += 1 + length
        return pos

    for _ in range(qdcount):
        offset = skip_name(resp, offset) + 4

    results: list[str] = []
    for _ in range(ancount):
        if offset >= len(resp):
            break
        offset = skip_name(resp, offset)
        if offset + 10 > len(resp):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[offset:offset + 10])
        offset += 10
        rdata = resp[offset:offset + rdlen]
        offset += rdlen
        if rtype == 1 and rdlen == 4 and qtype == 1:
            results.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and rdlen == 16 and qtype == 28:
            results.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return results


def _tcp_ping_single(ip: str, family: int, port: int, rounds: int,
                     timeout: float, use_mark: bool) -> dict:
    af = socket.AF_INET6 if family == 6 else socket.AF_INET
    rtts: list[float] = []
    last_err = ""

    for i in range(rounds):
        sock = socket.socket(af, socket.SOCK_STREAM)
        apply_so_mark(sock, use_mark)
        sock.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            addr = (ip, port, 0, 0) if family == 6 else (ip, port)
            sock.connect(addr)
            rtt = (time.perf_counter() - t0) * 1000.0
            rtts.append(round(rtt, 2))
            set_linger_rst(sock)
        except OSError as e:
            # 某些目标端口未开会立刻回 ECONNREFUSED，说明网络可达且握手往返已完成
            if e.errno == errno.ECONNREFUSED:
                rtt = (time.perf_counter() - t0) * 1000.0
                rtts.append(round(rtt, 2))
            else:
                last_err = str(e)
        finally:
            try:
                sock.close()
            except OSError:
                pass
        if i < rounds - 1:
            time.sleep(0.03)

    if not rtts:
        return {
            "ip": ip,
            "family": family,
            "port": port,
            "ok_count": 0,
            "total_rounds": rounds,
            "loss_pct": 100.0,
            "min_ms": None,
            "median_ms": None,
            "avg_ms": None,
            "jitter_ms": None,
            "error": last_err or "timeout",
        }

    diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
    jitter = round(sum(diffs) / len(diffs), 2) if diffs else 0.0
    loss_pct = round((rounds - len(rtts)) * 100.0 / rounds, 1)

    return {
        "ip": ip,
        "family": family,
        "port": port,
        "ok_count": len(rtts),
        "total_rounds": rounds,
        "loss_pct": loss_pct,
        "min_ms": round(min(rtts), 2),
        "median_ms": round(statistics.median(rtts), 2),
        "avg_ms": round(sum(rtts) / len(rtts), 2),
        "jitter_ms": jitter,
        "error": "",
    }


def probe_batch_ping(targets: list[dict], rounds: int = 6, timeout: float = 2.0,
                     concurrency: int = 4, use_mark: bool = True) -> list[dict]:
    """
    targets: [{"region": "ap-tokyo-1", "ip": "...", "family": 4, "port": 443}, ...]
    """
    results: list[dict] = []
    if not targets:
        return results

    with ThreadPoolExecutor(max_workers=max(1, min(concurrency, 8))) as pool:
        future_map = {}
        for t in targets:
            ip = t["ip"]
            fam = int(t.get("family", 4))
            port = int(t.get("port", 443))
            fut = pool.submit(_tcp_ping_single, ip, fam, port, rounds, timeout, use_mark)
            future_map[fut] = t

        for fut in as_completed(future_map):
            meta = future_map[fut]
            try:
                res = fut.result()
            except Exception as exc:
                res = {
                    "ip": meta["ip"],
                    "family": int(meta.get("family", 4)),
                    "port": int(meta.get("port", 443)),
                    "ok_count": 0,
                    "total_rounds": rounds,
                    "loss_pct": 100.0,
                    "min_ms": None,
                    "median_ms": None,
                    "avg_ms": None,
                    "jitter_ms": None,
                    "error": str(exc),
                }
            res["region"] = meta.get("region", "")
            results.append(res)

    return results


def probe_traceroute(ip: str, family: int = 4, port: int = 443,
                     max_ttl: int = 24, timeout: float = 2.2,
                     interval_ms: int = 15, use_mark: bool = True) -> dict:
    """
    并发非阻塞双栈 TCP Traceroute（约 2 秒完成全 24 跳）
    """
    t_start = time.perf_counter()
    try:
        norm_target_ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return {"ip": ip, "family": family, "error": "invalid_ip", "hops": [], "reached": False}

    af = socket.AF_INET6 if family == 6 else socket.AF_INET
    proto = socket.IPPROTO_ICMPV6 if family == 6 else socket.IPPROTO_ICMP

    try:
        icmp_sock = socket.socket(af, socket.SOCK_RAW, proto)
        icmp_sock.setblocking(False)
    except OSError as exc:
        return {
            "ip": norm_target_ip,
            "family": family,
            "error": f"raw_socket_failed: {exc}",
            "hops": [],
            "reached": False,
        }

    probes: dict[int, dict] = {}  # local_port -> {ttl, sent, sock, done}
    hops: dict[int, dict] = {}
    reached = False

    try:
        # Helper: 处理当前就绪的 ICMP 回包与终点 TCP SYN+ACK
        def _drain_events(wait_s: float) -> None:
            nonlocal reached
            active_tcp = [p["sock"] for p in probes.values() if not p["done"]]
            try:
                rlist, wlist, _ = select.select([icmp_sock], active_tcp, [], wait_s)
            except OSError:
                return

            now = time.perf_counter()
            sock_to_probe = {p["sock"]: p for p in probes.values() if not p["done"]}
            for ws in wlist:
                p = sock_to_probe.get(ws)
                if not p:
                    continue
                err = ws.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err in (0, errno.ECONNREFUSED):
                    ttl_w = p["ttl"]
                    rtt = round((now - p["sent"]) * 1000.0, 2)
                    hops[ttl_w] = {
                        "ttl": ttl_w,
                        "ip": norm_target_ip,
                        "rtt_ms": rtt,
                        "reached": True,
                    }
                    reached = True
                    p["done"] = True
                    set_linger_rst(ws)
                    try:
                        ws.close()
                    except OSError:
                        pass

            if icmp_sock in rlist:
                while True:
                    try:
                        pkt, addr = icmp_sock.recvfrom(4096)
                    except (BlockingIOError, OSError):
                        break

                    now_pkt = time.perf_counter()
                    hop_ip = addr[0].split("%")[0]

                    if family == 4:
                        if len(pkt) < 28:
                            continue
                        ihl = (pkt[0] & 0x0F) * 4
                        if len(pkt) < ihl + 8 + 20 + 2:
                            continue
                        icmp_type = pkt[ihl]
                        if icmp_type not in (11, 3):
                            continue
                        inner_off = ihl + 8
                        inner_ihl = (pkt[inner_off] & 0x0F) * 4
                        if len(pkt) < inner_off + inner_ihl + 2:
                            continue
                        inner_dst = socket.inet_ntop(
                            socket.AF_INET, pkt[inner_off + 16:inner_off + 20]
                        )
                        if inner_dst != norm_target_ip:
                            continue
                        src_port = struct.unpack(
                            "!H", pkt[inner_off + inner_ihl:inner_off + inner_ihl + 2]
                        )[0]
                        is_unreach = (icmp_type == 3)
                    else:
                        if len(pkt) < 8 + 40 + 2:
                            continue
                        icmp_type = pkt[0]
                        if icmp_type not in (3, 1):
                            continue
                        inner_off = 8
                        try:
                            inner_dst = str(ipaddress.IPv6Address(pkt[inner_off + 24:inner_off + 40]))
                        except Exception:
                            continue
                        if inner_dst != norm_target_ip:
                            continue
                        src_port = struct.unpack("!H", pkt[inner_off + 40:inner_off + 42])[0]
                        is_unreach = (icmp_type == 1)

                    p = probes.get(src_port)
                    if p and not p["done"]:
                        ttl_p = p["ttl"]
                        rtt = round((now_pkt - p["sent"]) * 1000.0, 2)
                        hops[ttl_p] = {
                            "ttl": ttl_p,
                            "ip": hop_ip,
                            "rtt_ms": rtt,
                            "reached": is_unreach,
                        }
                        if is_unreach:
                            reached = True
                        p["done"] = True
                        try:
                            p["sock"].close()
                        except OSError:
                            pass

        # 1. 错峰并发发出 TTL 1..max_ttl 的非阻塞 TCP SYN，并在间隔内实时收包
        for ttl in range(1, max_ttl + 1):
            tsock = socket.socket(af, socket.SOCK_STREAM)
            tsock.setblocking(False)
            apply_so_mark(tsock, use_mark)
            try:
                if family == 6:
                    tsock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
                    tsock.bind(("::", 0))
                    local_port = tsock.getsockname()[1]
                    tsock.connect_ex((norm_target_ip, port, 0, 0))
                else:
                    tsock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                    tsock.bind(("0.0.0.0", 0))
                    local_port = tsock.getsockname()[1]
                    tsock.connect_ex((norm_target_ip, port))
            except OSError:
                try:
                    tsock.close()
                except OSError:
                    pass
                continue

            probes[local_port] = {
                "ttl": ttl,
                "sent": time.perf_counter(),
                "sock": tsock,
                "done": False,
            }
            if interval_ms > 0:
                _drain_events(interval_ms / 1000.0)

        # 2. 统一事件循环继续收齐剩余回包
        deadline = time.perf_counter() + timeout
        while time.perf_counter() < deadline:
            active_tcp = [p["sock"] for p in probes.values() if not p["done"]]
            if not active_tcp:
                break
            wait_s = min(0.05, max(0.005, deadline - time.perf_counter()))
            _drain_events(wait_s)

            if reached:
                min_reached_ttl = min((h["ttl"] for h in hops.values() if h.get("reached")), default=max_ttl)
                all_earlier_done = all(ttl in hops for ttl in range(1, min_reached_ttl + 1))
                if all_earlier_done:
                    break
                deadline = min(deadline, time.perf_counter() + 0.15)
    finally:
        try:
            icmp_sock.close()
        except OSError:
            pass
        for p in probes.values():
            try:
                p["sock"].close()
            except OSError:
                pass

    # 裁剪输出：到第一个 reached 跳点为止；如果未到达，裁剪掉尾部连续超时 *
    final_limit = max_ttl
    if reached:
        final_limit = min(h["ttl"] for h in hops.values() if h.get("reached"))
    else:
        last_valid = 0
        for ttl in range(1, max_ttl + 1):
            if ttl in hops:
                last_valid = ttl
        final_limit = last_valid if last_valid > 0 else min(8, max_ttl)

    ordered_hops = []
    for ttl in range(1, final_limit + 1):
        if ttl in hops:
            ordered_hops.append(hops[ttl])
        else:
            ordered_hops.append({"ttl": ttl, "ip": "*", "rtt_ms": None, "reached": False})

    return {
        "ip": norm_target_ip,
        "family": family,
        "port": port,
        "reached": reached,
        "elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 1),
        "hops": ordered_hops,
    }
