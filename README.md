# Oracle Scanner (双线双栈 Oracle Cloud 监控与路由追踪)

分布式 **Hub + Agent** 架构，专为软路由（OpenWrt + passwall）与海外 VPS 协同打造：
- **Hub (`hub/`)**：部署在 JP / KR VPS 上（Docker），负责定时调度、Oracle 全大区 IP 同步、`signup-api` 可注册区域监控（带 JS 自愈）、SQLite 历史趋势存储与本地 GeoLite2 ASN/Country 绕路分析。
- **Agent (`agent/`)**：部署在 BL（电信）/ LD（联通）软路由（Docker 或纯 Python 3 标准库），主动长轮询 Hub，所有探测包强制带 `SO_MARK = 0xff` 绕过 `passwall` 走物理宽带直连出境。

## 快速部署

### 1. Hub 中心端 (JP / KR)
```bash
cd hub
docker compose up -d --build
# 查看日志获取自动生成的 HUB_TOKEN：
docker logs -f oracle-hub
```
默认监听 `8089` 端口。可通过环境变量 `WEB_PASSWORD` 开启面板 Basic 认证，通过 `WEBHOOK_URL` 接收新增可注册大区通知。

### 2. Agent 探针端 (BL / LD)
```bash
cd agent
cp .env.sample .env
# 修改 HUB_URL, HUB_TOKEN, NODE_ID (如 BL-电信 / LD-联通), USE_MARK=1
docker compose up -d
```
或直接用软路由 Python 3 运行：
```bash
python3 agent.py --hub http://your-hub-ip:8089 --token <HUB_TOKEN> --name BL-电信
```
