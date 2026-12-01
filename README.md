# 🦖 Sharizilla-NatNet

> **Ultra-Lightweight NAT Container Mesh & Cloudflare Edge Private Subscription Gateway**  
> 超微 NAT 容器精益边缘组网与 Cloudflare 全加密私有订阅门户自动化套件

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](#4-本地执行环境)
[![Runtime Memory](https://img.shields.io/badge/Container_RAM-~12MB_on_128MB_Alpine-success.svg)](#-%E4%B8%BA%E4%BB%80%E4%B9%88%E5%81%9A%E8%BF%99%E5%A5%97%E6%96%B9%E6%A1%88%E6%A0%B8%E5%BF%83%E6%9E%B6%E6%9E%84%E4%BA%AE%E7%82%B9)

**Sharizilla-NatNet** 将跨境网络链路解耦为极简高效的三层结构，专为 **\$0.10 ~ \$0.50/月 的 96MB~128MB 超微型 NAT 容器** 与 **Cloudflare Free 边缘网络** 打造：

```text
[控制面 Control Plane]
  纯净主域名 (NS 托管 Cloudflare · 强制 ECH=off · WAF + 15次/10s 防爆破限频)
         │
         ▼
  Cloudflare Worker (sub-portal) + Workers KV (PORTAL_KV · 全 secret_text 加密零明文源码)
         ├── 下发一人一密动态订阅 (/sing-box.json · /clash.yaml · /shadowrocket.yaml · /sub.txt)
         └── 接收节点 1h 增量 HMAC 流量上报 (/api/metrics · 空闲 0 请求) & 渲染 /admin 审计看板

[数据面 Data Plane — 类神经网络三层前向拓扑]
  [输入层 Client] ──(纯 UDP Hysteria2 · 10 离散端口跳跃抗 QoS · SPKI 指纹钉扎)──▶ [隐藏跳板层 Entry NAT]
                                                                                 (亚太近邻优化直连小鸡)
                                                                                          │
                                       (海外骨干网 detour / dialer-proxy 链式中转) ─────────┘
                                                           │
                                                           ▼
                                              [输出激活层 Exit NAT / VPS]
                                     (VLESS-Reality 无流控锁 / Hy2 纯 UDP 热备)
                                     (欧美超廉价原生纯净 IP + 可选内嵌 WARP IPv6 防送中)
```

---

## 🚀 选择你的启动方式（双通道直达）

无论你习惯自己掌控每一行配置，还是希望直接把面板信息丢给 AI 全自动搞定，底层均共用同一套幂等引擎：

| 模式入口 | 适用人群与体验特点 | 直达链接 |
| :--- | :--- | :--- |
| 🛠️ **通道一：手动填表一键执行** | 照单填完 `.env` 与 `bootstrap.yaml` 两份模板，运行一行 `python natnet.py bootstrap` 自动跑完 CF 加固、建 KV、发门户、装小鸡与跨国组链（亦支持分步子命令精细操作）。 | 👉 **[阅读《手动部署完整指南》(MANUAL_GUIDE.md)](docs/MANUAL_GUIDE.md)** |
| 🤖 **通道二：直接丢给 AI 自动执行** | **免手抄离散端口！** 内置即粘即用的引导 Prompt 与标准 [`SKILL.md`](SKILL.md)。直接把你的 CF Token、独角鲸云 Key 或任意 NAT 商家面板杂乱文本丢给 Claude Code / Antigravity / Cursor，由 AI 自动提取端口池、选机测速、全栈部署并留存为长期运维管家。 | 👉 **[阅读《AI 全托管执行指南》(AI_AGENT_GUIDE.md)](docs/AI_AGENT_GUIDE.md)** |

---

## ✨ 为什么做这套方案？（核心架构亮点）

1. **压榨 96MB~128MB 超微容器极限，拒绝重型面板 OOM**
   - 自动静态编译并校验仅保留 `quic / utls / wireguard / v2ray_api` 的瘦身内核 `sing-box-lite`（兼容 `amd64` 与 `arm64`），配合 `GOMEMLIMIT` 无感防 OOM 软气囊，**运行时常驻物理内存仅 `10~15 MB`**。
   - **0 Python / 0 Agent 常驻流量统计**：复用系统自带 `crond`，每小时运行纯 POSIX `sh` + `curl --http2-prior-knowledge` + `od`/`awk` 解码 gRPC Protobuf 增量字节，无流量时静默跳过（0 网络请求、0 KV 写入）。
2. **彻底告别高危 GitHub Gist 与第三方公开订阅转换**
   - 订阅控制面运行在你自己账号下的 Cloudflare Worker，所有节点密码、白名单与密钥均通过 **Cloudflare Encrypted `secret_text`** 注入（超 `4.5KB` 自动按 UTF-8 安全分片），即便源码被 API 读取也**零明文泄露**。
   - 内置**一人一密动态分发**：给家人或朋友开通白名单时（`natnet.py user add`），每台小鸡自动为其派生独立的 Hy2 密码与 VLESS UUID，并在 `/admin` 后台独立统计每人月流量及 **7 天境外 IP 订阅防泄露告警**。
3. **大陆免裸 TCP 直连 + 海外跨国链式拉起廉价原生 IP**
   - 大陆入口层默认仅暴露纯 UDP **Hysteria 2（10 端口离散跳跃 + Brutal 抗丢包 + ECDSA P-256 证书指纹钉扎）**，避开 NAT 小鸡极易被封禁的大陆入向 TCP。
   - 海外落地层通过客户端原生 `detour` / `dialer-proxy` 在海外高速转发至 `VLESS-Reality`（或纯 UDP `Hy2` 热备），让你用 \$0.10/月的偏远欧美垃圾线路小鸡也能跑出亚太直连级的低延迟与原生全绿解锁。
4. **双模 VPS 兼容：独角鲸云全自动 API + 任意第三方 SSH NAT 通吃**
   - **独角鲸云 (Narwhal Cloud)**：支持 API 市场防坑筛选、中国三网测速、防封蹲守买机及自动申请端口映射。
   - **任意其他 NAT / 普通独立 VPS**：无需任何云厂商 API！无论是常见的 **1:1 内外同端口段 NAT**（如 `40101-40110`，无需容器具备 `iptables` 特权即可多端口直监）还是异端口 DNAT 映射，覆盖 **Alpine (OpenRC)** 与 **Debian / Ubuntu (systemd)** 一键部署。

---

## 📋 部署前必读：4 步前置准备清单 (Prerequisites)

在点击上方「手动指南」或「AI 指南」开跑前，请提前准备好以下 4 项基础原料：

### 1. 域名与 Cloudflare 控制面准备（必选，约 \$1~\$2/年）
- **未墙纯净域名 1 个**：可在 Spaceship、Namesilo、 Porkbun 等注册一个冷门后缀或普通 `.xyz` / `.top` 域名。由于该域名用于国内客户端直连拉取订阅及小鸡上报流量，**请确保域名未被 GFW 污染**。
- **托管至 Cloudflare（免费计划即可）**：注册 Cloudflare 账号，添加该域名并按提示修改域名注册商处的 Nameservers (NS) 指向 Cloudflare，等待状态变为 `Active`。
  > ⚠️ **两条铁律**：  
  > 1. **严禁将任何 VPS 代理节点的连接 IP 开启 Cloudflare CDN 小云朵 (`Proxied`)**！本项目仅用 Worker 托管订阅控制面，代理数据面全部直连小鸡公网 IP。  
  > 2. 国内直连控制面域名必须关闭 `ECH`（否则下发 `cloudflare-ech.com` 会被重置连接）——本工具 `init` 时会自动帮你关闭 `ECH` 并加固 WAF 限频。

### 2. NAT 容器 / VPS 选购准备（丰俭由人：单机可跑，双机封神）
你可以只买 **1 台亚太入口机** 直接跑纯直连，也可以按 **「1 台优化入口 + 1~N 台廉价落地」** 组合出最强性价比：

| 机器角色 | 是否必选 | 选机核心指标与避坑建议 | 端口与系统要求 |
| :--- | :---: | :--- | :--- |
| **角色 A：入口直连机**<br>(如日本 / 香港 / 新加坡 / 美西优化) | **必选 (至少 1 台)** | **核心看中国三网 UDP 延迟与丢包**。注意避开商家说明中标注“已阻断 / 被墙 / 套 CF / 纯落地”的机器（独角鲸云可用 `natnet.py market --safe-only` + `test-speed` 自动筛查）。 | • 内存 `>= 96MB`（推荐 Alpine 3.20+ 或 Debian/Ubuntu）<br>• **1 个外网 SSH TCP 端口**<br>• **5~10 个外网可用 UDP 端口**（用于 Hy2 端口跳跃） |
| **角色 B：海外落地机**<br>(如美国南部 / 欧洲等廉价机房) | **可选 (推荐搭配)** | **完全不挑大陆直连线路！** 哪怕大陆直连丢包 80% 也没关系（流量由角色 A 在海外中转过去）。只看重 **月付极低（如 \$0.10~\$0.30/月）+ 原生纯净 IP 解锁流媒体/AI**。 | • 内存 `>= 96MB`<br>• **1 个外网 SSH TCP 端口**<br>• **至少 1 个外网 TCP 端口**（跑 VLESS-Reality）与少量 UDP 端口 |
| **角色 C：IP“送中”救活**<br>(Cloudflare Zero Trust WARP) | **可选 (免费兜底)** | 若买到的超低价落地机 IP 被 Google/Gemini 识别为中国区（俗称“送中”），无需换机，可零成本接入内嵌 WARP IPv6 分流解锁（详见 [WARP_IPV6_GUIDE.md](docs/WARP_IPV6_GUIDE.md)）。 | • 免费注册 Cloudflare Zero Trust 提取 WireGuard 凭据即可，0 额外内存进程 |

### 3. API 密钥申请准备（最小权限原则）
- **Cloudflare Scoped API Token（必选）**：
  1. 登录 [Cloudflare Dashboard -> API Tokens](https://dash.cloudflare.com/profile/api-tokens) 点击 **Create Token -> Create Custom Token**。
  2. 授予以下精确最小权限（避免使用高危 Global API Key）：
     - `Account` - `Workers Scripts` : **Edit**
     - `Account` - `Workers KV Storage` : **Edit**
     - `Zone` - `Zone Settings` : **Edit** *(用于关闭 ECH / 0-RTT / 开启 HSTS)*
     - `Zone` - `DNS` : **Edit** *(用于自动挂载 `sub.<你的域名>` 自定义子域)*
     - `Zone` - `Zone WAF` : **Edit** *(用于配置防扫描器与 15次/10s 防爆破限频；若不授权此项，初始化时加 `--skip-waf` 即可)*
  3. `Account Resources` 与 `Zone Resources` 选择你的账号与对应域名，生成并保存该 Token（无需手动去翻找 `Account ID` 和 `Zone ID`，脚本会自动查询）。
- **服务器接入凭据（按你的商家二选一或混用）**：
  - **独角鲸云用户**：在独角鲸云个人中心申请 `API Key`（填入 `NARWHAL_API_KEY`）。
  - **其他任意 NAT / 普通 VPS 用户**：无需 API Key！只需从商家后台复制 **`公网入口 IP`、`SSH 端口`、`root 密码` 以及分配给你的 `外网可用端口范围`（如 `40101-40120`）**。

### 4. 本地执行环境
- 本机安装 **Python `3.10+`** 与 **Git**，执行 `pip install -r requirements.txt` 安装轻量依赖（仅 `paramiko`、`requests`、`PyYAML`）。
- 建议本机存在 SSH 密钥对（若无，可在终端执行 `ssh-keygen -t ed25519` 一路回车生成；脚本部署时会自动将公钥注入小鸡并加固免密登录）。

---

## 📱 门户生成的多端订阅端点一览

部署完成后，访问 `https://sub.<你的域名>/?token=<白名单Token>` 即可打开带离线二维码与赛博拓扑状态页的私有控制台，支持以下全部现代客户端：

| 订阅路径 | 适用客户端 | 核心特性 |
| :--- | :--- | :--- |
| `/sing-box.json?token=...` | **sing-box `1.14.0+`** (Windows / macOS / iOS / Android SFA) | 现代 `type: "fakeip"`、`store_fakeip`、Google 24 域防漏、三网段清洁 CF IP 防 TUN 死锁、国内冷门域二次直连兜底 |
| `/sing-box-global.json?token=...` | **sing-box 全局接管** *(仅管理员 Token 可见)* | 除内网与控制面外 100% 流量强制走代理 FakeIP，适合严格防泄露场景 |
| `/clash.yaml?token=...` | **Clash Verge Rev / Mihomo** | `respect-rules` + `direct-nameserver` 零泄露分流 DNS、Hy2 SHA-256 指纹钉扎、`dialer-proxy` 链式中转 |
| `/shadowrocket.yaml?token=...` | **iOS Shadowrocket (小火箭)** | 纯净 `proxies:` YAML 下发（完整支持 Hy2 端口跳跃与链式中转，不覆写本地规则） |
| `/sub.txt?token=...` | **v2rayN / NekoBox / 通用客户端** | 默认返回纯直连节点 Base64 URI；检测到 `Shadowrocket` UA 自动切 YAML |
| `/admin?key=<ADMIN_KEY>` | **管理员浏览器后台** | 恒定时间 HMAC 鉴权看板，查看全节点与每人当月上下行流量、24h 活跃网段与 7d 境外 IP 告警，支持一键清零 |

---

## 🧰 常用命令行速查 (`natnet.py`)

```bash
# 1. 一键声明式全栈通关（填好 .env 与 bootstrap.yaml 后执行）
python natnet.py bootstrap --show-secrets

# 2. 单独初始化 Cloudflare 控制面（自动查 ID、建 PORTAL_KV、关 ECH、发门户）
python natnet.py init --show-secrets

# 3. 部署节点（模式 A：独角鲸云 API 自动开端口 / 模式 B：任意普通 SSH NAT 机）
python natnet.py deploy-vpn <VM_UUID> --label "🇯🇵 日本"
python natnet.py deploy-ssh --host 198.51.100.20 --ssh-port 41022 --password "xxx" --udp-ports "41001-41010" --enable-vless-exit --vless-port 41020 --label "🇺🇸 美南" --region US

# 4. 编排跨国链式中转（让日本入口机在海外拉起美南落地机）
python natnet.py chain --entry 日本 --exit 美南 --title "🇺🇸 美南-中转"

# 5. 一人一密白名单用户增删查（加 --sync 自动将独立密码推送至所有小鸡与门户）
python natnet.py user list --show-secrets
python natnet.py user add "朋友小王" --sync
python natnet.py user del "朋友小王" --sync

# 6. 流量、余额与订阅防泄露一键安全审计
python natnet.py audit
```

---

## 📚 文档导航

- 🛠️ **[手动部署完整指南 (`docs/MANUAL_GUIDE.md`)](docs/MANUAL_GUIDE.md)**：从零申请到一键上线的分步实操手册。
- 🤖 **[AI 全托管执行指南 (`docs/AI_AGENT_GUIDE.md`)](docs/AI_AGENT_GUIDE.md)**：直接复制给 AI 编程助手的自动化部署 Prompt 与长期 Skill 挂载方法。
- 🌐 **[IP“送中”治理：内嵌 Zero Trust WARP IPv6 分流指南 (`docs/WARP_IPV6_GUIDE.md`)](docs/WARP_IPV6_GUIDE.md)**：在 128MB 无原生 IPv6 容器上零内存开销解锁 Google / Gemini。
- 🩺 **[全栈实战故障排障宝典 (`docs/TROUBLESHOOTING.md`)](docs/TROUBLESHOOTING.md)**：涵盖 ECH 连接重置、TUN Hairpin 自环、小容器 OOM 判别、VLESS vs Hy2 组链原理等生产踩坑总结。

---

## ⚖️ 合规声明与开源许可

本项目基于 [MIT License](LICENSE) 开源，仅用于超微型 Linux 容器资源调优、边缘 Serverless 网关安全架构及跨境企业/学术网络通信技术研究。请严格遵守所在国家或地区法律法规及云服务商服务条款（ToS），切勿用于任何违法违规用途。
