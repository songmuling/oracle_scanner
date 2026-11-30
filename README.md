# Oracle Scanner (双线双栈 Oracle Cloud 监控与路由追踪)

分布式 **Hub + Agent** 架构，专为软路由（OpenWrt + passwall）与海外 VPS 协同打造：
- **Hub (`hub/`)**：部署在海外 VPS 上（Docker），负责定时调度、Oracle 全大区双栈 IP 同步（含 `.ds.oci.customer-oci.com` IPv6）、`signup-api` 可注册区域监控（带 403 退避与 JS 自愈）、SQLite WAL 历史趋势存储与本地 GeoLite2 ASN/Country 绕路分析。
- **Agent (`agent/`)**：部署在软路由（Docker 或纯 Python 3 标准库），主动长轮询 Hub（无需软路由开入站端口），所有探测包强制带 `SO_MARK = 0xff` 绕过 `passwall` 走物理宽带直连出境。

## 核心功能

- **双线双栈矩阵与优选推荐**：同时展示各探针节点到全量 Oracle 大区的 IPv4 / IPv6 TCP 443 延迟、抖动与丢包率；顶部自动计算 **`当前可注册优选 Top 5`**，并默认按综合延迟排序。
- **极简直连 / 绕路智能识别**：结合 **终点物理 RTT + GeoLite2 跳点国家** 双重校验，直接标出 **`直连`** / **`绕路`**；悬停标签看路径摘要，点击秒开缓存跳点表，支持一键实时并发双栈 Traceroute。
- **24 小时晚高峰对比曲线**：每 15 分钟自动采集入库，点击 `📈 24h` 同图对比多探针双栈延迟走势。
- **Oracle 可注册区监控与自愈**：每 3 小时检查 `signup-api.cloud.oracle.com`，区分 `可注册` / `未开放`，新增区域（如 `kulai` / `malaysia`）触发顶部高亮告警与 Webhook 推送；接口变更自动抓取前端 JS 自愈。
- **自定义服务器监控 + 万能临时测速**：支持添加长期监控的自有 VPS（独立 IPv4 / IPv6 域名或 IP 输入框），以及底部任意 IP / 域名一次性双线测试。

## 快速部署

### 1. Hub 中心端 (VPS)
```bash
cd hub
docker compose up -d --build
# 查看日志获取自动生成的 HUB_TOKEN：
docker logs -f oracle-hub
```
默认监听 `8089` 端口。可通过环境变量 `WEB_PASSWORD` 开启面板 Basic 认证，通过 `WEBHOOK_URL` 接收新增可注册大区通知。

### 2. Agent 探针端 (软路由 / Linux)
```bash
cd agent
cp .env.sample .env
# 修改 HUB_URL, HUB_TOKEN, NODE_ID (如 BL-电信 / LD-联通), USE_MARK=1
docker compose up -d
```
或直接用软路由 Python 3 运行（零第三方依赖）：
```bash
python3 agent.py --hub http://your-hub-ip:8089 --token <HUB_TOKEN> --name BL-电信
```
