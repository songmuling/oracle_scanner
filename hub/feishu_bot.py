#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
飞书自建应用 WebSocket 长连接双向对话机器人
- 无需暴露公网回调 URL，由 Hub 主动连接飞书服务端
- 支持自然语言/关键词查询节点延迟、24h/晚高峰曲线统计、可注册优选区、在线状态及临时测速
"""

import collections
import json
import os
import re
import threading
import time

try:
    import lark_oapi as lark
    from lark_oapi.api.im.v1 import (
        CreateMessageRequest,
        CreateMessageRequestBody,
        ReplyMessageRequest,
        ReplyMessageRequestBody,
    )
except ImportError:
    lark = None

_API_CLIENT = None

SEEN_MSG_IDS = collections.deque(maxlen=500)
SEEN_LOCK = threading.Lock()

IP_OR_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9.-])("
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"
    r"|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}"
    r")(?![A-Za-z0-9.-])"
)


def _build_card(title: str, md_body: str, color: str = "blue") -> str:
    card = {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": color,
            "title": {"tag": "plain_text", "content": title},
        },
        "elements": [
            {"tag": "div", "text": {"tag": "lark_md", "content": md_body}},
        ],
    }
    return json.dumps(card, ensure_ascii=False)


def _reply_card(client, message_id: str, title: str, md_body: str, color: str = "blue") -> None:
    req = (
        ReplyMessageRequest.builder()
        .message_id(message_id)
        .request_body(
            ReplyMessageRequestBody.builder()
            .msg_type("interactive")
            .content(_build_card(title, md_body, color))
            .build()
        )
        .build()
    )
    resp = client.im.v1.message.reply(req)
    if not resp.success():
        print(f"[!] Feishu reply failed: code={resp.code} msg={resp.msg}", flush=True)


def send_alert_card(chat_id: str, title: str, detail: str = "", level: str = "highlight") -> bool:
    if _API_CLIENT is None or not chat_id:
        return False
    color = "green" if level in ("highlight", "success") else ("orange" if level == "warn" else "blue")
    ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    md_lines = [f"**详情**：{detail}" if detail else "**状态**：已触发监控告警", f"**时间**：{ts_str}"]
    req = (
        CreateMessageRequest.builder()
        .receive_id_type("chat_id")
        .request_body(
            CreateMessageRequestBody.builder()
            .receive_id(chat_id)
            .msg_type("interactive")
            .content(_build_card(f"🌐 Oracle Scanner · {title}", "\n".join(md_lines), color))
            .build()
        )
        .build()
    )
    resp = _API_CLIENT.im.v1.message.create(req)
    if not resp.success():
        print(f"[!] Feishu alert push failed: code={resp.code} msg={resp.msg}", flush=True)
        return False
    return True


def _norm_name(s: str) -> str:
    return re.sub(r"[\s·\-_().（）]+", "", (s or "").lower())


def _find_matching_regions(text: str, regions: list[dict]) -> list[dict]:
    ntext = _norm_name(text)
    if not ntext:
        return []
    hits = []
    for r in regions:
        rk = (r.get("region_key") or "").lower()
        dn = _norm_name(r.get("display_name") or "")
        tags = _norm_name(r.get("tags") or "")
        # 精确或包含匹配 region_key
        if rk and len(rk) >= 4 and rk in text.lower():
            hits.append((100, r))
            continue
        # 匹配中文名去掉通用前缀后的核心地名（如 "日本东京" -> "东京", "新加坡一区" -> "新加坡"）
        if dn and len(dn) >= 2 and dn in ntext:
            hits.append((90 + len(dn), r))
            continue
        # 拆出中文地名片段（如 "日本 · 大阪" -> ["日本", "大阪"]）
        parts = [p for p in re.split(r"[\s·()（）]+", r.get("display_name") or "") if len(p) >= 2]
        score = 0
        for p in parts:
            pn = _norm_name(p)
            if pn and pn in ntext:
                score += 20 + len(pn)
        if tags and len(tags) >= 3 and tags in ntext:
            score += 30
        if score > 0:
            hits.append((score, r))
    hits.sort(key=lambda x: -x[0])
    # 去重并只取最高分梯队（最多 3 个，比如搜 "日本" 会匹配东京和大阪）
    if not hits:
        return []
    top_score = hits[0][0]
    out = []
    seen = set()
    for sc, r in hits:
        if sc >= max(22, top_score - 15) and r["region_key"] not in seen:
            seen.add(r["region_key"])
            out.append(r)
        if len(out) >= 3:
            break
    return out


def _fmt_ms(v) -> str:
    return f"{round(float(v), 1)}ms" if v is not None else "超时"


def _handle_query(ctx: dict, raw_text: str) -> tuple[str, str, str]:
    text = re.sub(r"@_user_\d+", "", raw_text or "").strip()
    low = text.lower()

    if not text or any(k in low for k in ("帮助", "help", "菜单", "怎么用", "指令")):
        help_md = (
            "你可以直接用自然语言或关键词问我：\n"
            "• **查状态**：`状态` / `探针在线吗` / `家里公网IP`\n"
            "• **查优选区**：`优选` / `哪些区能注册` / `推荐几个快的区`\n"
            "• **查指定节点**：`春川怎么样` / `昨晚高峰日本和新加坡哪个稳` / `新加坡一区`\n"
            "• **临时测 IP/域名**：`测 1.1.1.1` / `帮我测一下 jp.example.com 绕不绕`\n"
            "• **远程控制**：`立即测速` / `刷新可注册区`"
        )
        return "🤖 Oracle Scanner 助手", help_md, "blue"

    # 1. 状态查询
    if any(k in low for k in ("状态", "探针", "在线", "公网", "家里ip")):
        ov = ctx["get_overview"]()
        agents = ov.get("agents", [])
        ret_agents = ov.get("return_agents", [])
        lines = ["**探针节点（BL / LD）**："]
        for a in agents:
            st = "🟢 在线" if a["online"] else "🔴 离线"
            lines.append(
                f"• **{a['node_name']}** {st} | v4: `{a.get('public_v4') or '-'}` | v6: `{a.get('public_v6') or '-'}`"
            )
        if ret_agents:
            lines.append("\n**回程验证节点**：")
            for ra in ret_agents:
                st = "🟢" if ra["online"] else "🔴"
                lines.append(f"• {st} **{ra['node_name']}** (绑定 `{ra.get('bind_region') or '-'}`)")
        ts_p = ov.get("last_probe_dispatch") or 0
        ts_s = ov.get("last_signup_check") or 0
        t_p = time.strftime("%m-%d %H:%M", time.localtime(ts_p)) if ts_p else "未执行"
        t_s = time.strftime("%m-%d %H:%M", time.localtime(ts_s)) if ts_s else "未执行"
        lines.append(f"\n最近全量测速：`{t_p}` ｜ 注册区检查：`{t_s}`")
        return "📡 探针与节点状态", "\n".join(lines), "blue"

    # 2. 刷新可注册区
    if any(k in low for k in ("刷新注册", "检查注册", "刷新可注册")):
        res = ctx["run_signup"]()
        if not res.get("ok"):
            return "⚠️ 刷新可注册区失败", res.get("error", "未知错误"), "orange"
        cnt = len(res.get("regions", []))
        kulai = res.get("kulai_hits", [])
        extra = f"\n🎉 **发现 Kulai**：{kulai}" if kulai else ""
        return "🔍 已刷新 Oracle 可注册区", f"当前共有 **{cnt}** 个可注册 Home Region。{extra}", "green"

    # 3. 立即全量测速
    if low in ("测速", "立即测速", "全量测速", "立即全量测速") or (
        ("立即" in low or "全量" in low) and "测速" in low
    ):
        res = ctx["dispatch_ping"]()
        if res.get("ok"):
            return "⚡ 已触发全量双栈测速", f"已向在线探针下发 **{res.get('target_count', 0)}** 个双栈目标，约 15 秒后入库。", "green"
        return "⚠️ 触发测速失败", res.get("error", "无在线探针"), "orange"

    # 4. 临时测指定 IP 或域名（文本中含 IP 或域名，且带测/ping/trace/绕等词，或整句就是一个 IP/域名）
    m_target = IP_OR_DOMAIN_RE.search(text)
    if m_target and (
        text.strip() == m_target.group(1)
        or any(k in low for k in ("测", "ping", "trace", "路由", "绕", "延迟", "速度"))
    ):
        target = m_target.group(1)
        res = ctx["run_custom_probe"](target, 443)
        if not res.get("ok"):
            return f"⚠️ 测速失败: {target}", res.get("error", "未知错误"), "orange"
        lines = [f"目标：`{target}`\n"]
        for nname in sorted((res.get("nodes") or {}).keys()):
            obj = res["nodes"][nname]
            if not obj.get("ok"):
                lines.append(f"• **{nname}**：{obj.get('error', '失败')}")
                continue
            pings = obj.get("pings") or []
            p_parts = []
            for p in sorted(pings, key=lambda x: x.get("family", 4)):
                fam = p.get("family", 4)
                tr = obj.get("trace_v6") if fam == 6 else obj.get("trace_v4")
                rtag = f" [{tr.get('route_tag')}]" if tr and tr.get("route_tag") else ""
                p_parts.append(f"v{fam}: **{_fmt_ms(p.get('median_ms'))}** (丢包 {p.get('loss_pct')}%){rtag}")
            lines.append(f"• **{nname}**：{' ｜ '.join(p_parts) if p_parts else '无解析记录'}")
        return f"🛠️ 双线实时测速: {target}", "\n".join(lines), "blue"

    # 5. 优选 / 可注册推荐
    if any(k in low for k in ("优选", "推荐", "top", "能注册", "可注册", "能买", "选哪个", "开哪个")):
        ov = ctx["get_overview"]()
        matrix = ov.get("matrix", {})
        agents = ov.get("agents", [])
        cands = []
        for r in ov.get("regions", []):
            if not r.get("is_signup_available") or r.get("area") == "CUSTOM":
                continue
            rk = r["region_key"]
            m = matrix.get(rk, {})
            scores = []
            desc_parts = []
            for a in agents:
                nd = m.get(a["node_name"], {})
                best = None
                best_fam = 4
                for fam in ("4", "6"):
                    d = nd.get(fam)
                    if d and d.get("median_ms") is not None and d.get("loss_pct", 100) < 50:
                        if best is None or d["median_ms"] < best["median_ms"]:
                            best = d
                            best_fam = int(fam)
                if best:
                    scores.append(best["median_ms"] + best.get("loss_pct", 0) * 5)
                    rt = f"[{best['route_tag']}]" if best.get("route_tag") else ""
                    desc_parts.append(f"{a['node_name'].split('-')[0]} v{best_fam}:{round(best['median_ms'])}ms{rt}")
            if scores:
                cands.append((sum(scores) / len(scores), r, " / ".join(desc_parts)))
        cands.sort(key=lambda x: x[0])
        if not cands:
            return "🎯 可注册优选区", "暂无可用测速数据，请先触发一次测速。", "orange"
        lines = [
            f"**{idx}. {r['display_name']}** (`{r['region_key']}`)\n   {desc}"
            for idx, (_sc, r, desc) in enumerate(cands[:6], 1)
        ]
        return "🎯 当前可注册优选 Top 6", "\n".join(lines), "green"

    # 6. 指定区域 / 自定义节点查询（支持 24h / 晚高峰统计）
    ov = ctx["get_overview"]()
    matched = _find_matching_regions(text, ov.get("regions", []))
    if matched:
        ask_peak = any(k in low for k in ("高峰", "昨晚", "晚上", "24", "曲线", "稳", "趋势", "丢包"))
        matrix = ov.get("matrix", {})
        agents = ov.get("agents", [])
        blocks = []
        for r in matched:
            rk = r["region_key"]
            status_txt = "自定义" if r["area"] == "CUSTOM" else ("✅ 可注册" if r["is_signup_available"] else "未开放")
            sub_lines = [f"**{r['display_name']}** (`{r['endpoint_host'] if r['area'] == 'CUSTOM' else rk}`) · {status_txt}"]
            m = matrix.get(rk, {})
            for a in agents:
                nd = m.get(a["node_name"], {})
                parts = []
                for fam in ("4", "6"):
                    d = nd.get(fam)
                    if not d:
                        continue
                    rt = f" [{d['route_tag']}]" if d.get("route_tag") else ""
                    parts.append(f"v{fam}: **{_fmt_ms(d.get('median_ms'))}** (丢包 {d.get('loss_pct')}%){rt}")
                if parts:
                    sub_lines.append(f"• {a['node_name']}：{' ｜ '.join(parts)}")
            if ask_peak:
                stats = ctx["query_region_24h"](rk)
                if stats:
                    sub_lines.append("• 📊 24h / 晚高峰(20-23点)统计：")
                    for st in stats:
                        pk = f" ｜ 晚高峰均 {_fmt_ms(st['peak_avg'])}" if st.get("peak_avg") is not None else ""
                        sub_lines.append(
                            f"  - {st['node_name']} v{st['family']}：均 {_fmt_ms(st['avg_ms'])} (最低 {_fmt_ms(st['min_ms'])} / 最高 {_fmt_ms(st['max_ms'])} / 均丢包 {st['avg_loss']}%){pk}"
                        )
            blocks.append("\n".join(sub_lines))
        return "📊 节点延迟与路由详情", "\n\n".join(blocks), "blue"

    return (
        "🤔 没太听懂你的意思",
        "试试问我：`优选`、`状态`、`春川怎么样`、`昨晚高峰新加坡稳吗`、`测 1.1.1.1`，或发 `帮助` 查看全部用法。",
        "orange",
    )


def start_bot_thread(ctx: dict) -> None:
    global _API_CLIENT
    app_id = os.environ.get("FEISHU_APP_ID", "").strip()
    app_secret = os.environ.get("FEISHU_APP_SECRET", "").strip()
    if not app_id or not app_secret:
        return
    if lark is None:
        print("[!] lark-oapi 未安装，跳过飞书长连接机器人启动", flush=True)
        return

    allowed_raw = os.environ.get("FEISHU_ALLOWED_USERS", "").strip()
    allowed_users = {x.strip() for x in allowed_raw.split(",") if x.strip()}

    api_client = lark.Client.builder().app_id(app_id).app_secret(app_secret).build()
    _API_CLIENT = api_client

    def on_message(data) -> None:
        try:
            ev = data.event
            msg = ev.message
            msg_id = msg.message_id
            with SEEN_LOCK:
                if msg_id in SEEN_MSG_IDS:
                    return
                SEEN_MSG_IDS.append(msg_id)

            if msg.message_type != "text":
                return

            sender_id = ""
            if ev.sender and ev.sender.sender_id:
                sender_id = ev.sender.sender_id.open_id or ""
            if allowed_users and sender_id not in allowed_users:
                print(f"[!] Feishu bot ignored unauthorized user: {sender_id}", flush=True)
                return

            if msg.chat_id and ctx.get("set_notify_chat"):
                ctx["set_notify_chat"](msg.chat_id)

            content_obj = json.loads(msg.content or "{}")
            text = content_obj.get("text", "")
            print(f"[Feishu] msg from {sender_id}: {text}", flush=True)

            def _worker():
                try:
                    title, md_body, color = _handle_query(ctx, text)
                    _reply_card(api_client, msg_id, title, md_body, color)
                except Exception as exc:
                    print(f"[!] Feishu worker error: {exc}", flush=True)

            threading.Thread(target=_worker, daemon=True).start()
        except Exception as exc:
            print(f"[!] Feishu on_message error: {exc}", flush=True)

    event_handler = (
        lark.EventDispatcherHandler.builder("", "")
        .register_p2_im_message_receive_v1(on_message)
        .build()
    )

    def _run_ws():
        while True:
            try:
                print("[*] 启动飞书 WebSocket 长连接机器人...", flush=True)
                ws_client = lark.ws.Client(
                    app_id,
                    app_secret,
                    event_handler=event_handler,
                    log_level=lark.LogLevel.WARNING,
                )
                ws_client.start()
            except Exception as exc:
                print(f"[!] Feishu WS disconnected: {exc}, reconnecting in 5s...", flush=True)
                time.sleep(5)

    threading.Thread(target=_run_ws, daemon=True).start()
