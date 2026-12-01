# 🦖 Sharizilla-NatNet

> **Ultra-Lightweight NAT Container Mesh & Cloudflare Edge Private Subscription Gateway**  
> 超微 NAT 容器精益边缘组网与 Cloudflare 全加密私有订阅门户自动化套件

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](#4-本地执行环境)
[![Runtime Memory](https://img.shields.io/badge/Container_RAM-~12MB_on_128MB_Alpine-success.svg)](#-%E4%B8%BA%E4%BB%80%E4%B9%88%E9%80%89%E6%8B%A9%E8%BF%99%E5%A5%97%E8%B7%AF%E7%BA%BF)
[![System Architecture](https://img.shields.io/badge/%F0%9F%8F%97%EF%B8%8F_Architecture-%E5%AE%8C%E6%95%B4%E6%8A%80%E6%9C%AF%E6%9E%B6%E6%9E%84%E8%AF%A6%E8%A7%A3-8A2BE2.svg)](docs/ARCHITECTURE.md)

**Sharizilla-NatNet** 将订阅控制面托管于免费的 **Cloudflare Edge**，将代理数据面运行在 **\$0.10 ~ \$0.50/月的超微型 NAT 容器** 上，打造一套「铁打的私有门户、流水的廉价节点」全自动组网方案。

---

## 🚀 快速开始与核心入口

| 导航入口 | 适用场景与内容说明 | 直达链接 |
| :--- | :--- | :--- |
| 🛠️ **手动填表一键执行** | 照单填完 `.env` 与 `bootstrap.yaml`，一行 `python natnet.py bootstrap` 全自动跑通 CF 加固、发门户、装小鸡与跨国组链（亦支持分步命令操作）。 | 👉 **[《手动部署完整指南》](docs/MANUAL_GUIDE.md)** |
| 🤖 **丢给 AI 全自动执行** | **免手抄离散端口！** 内置一键引导 Prompt 与标准 [`SKILL.md`](SKILL.md)，直接把 CF Token、独角鲸云 Key 或任意 NAT 面板文本粘贴给 AI 自动完成选机、部署与长期运维。 | 👉 **[《AI 全托管执行指南》](docs/AI_AGENT_GUIDE.md)** |
| 🏗️ **完整项目技术架构** | 深入图解「控制面/数据面解耦」、加密分片门户、10 端口跳跃、跨国链式路由、内嵌 WARP 解锁与零常驻流量计量原理。 | 👉 **[《全景技术架构详解》](docs/ARCHITECTURE.md)** |

---

## ✨ 为什么选择这套路线？

- 🔄 **换机不换订阅（IP 被封 30 秒无感复活）**：控制面与节点彻底解耦。几毛钱的廉价 NAT 小鸡一旦 IP 被封或线路劣化，随时销毁重开跑一行命令热同步至 Cloudflare 门户——**自己与亲友的所有设备永久无需重导配置，刷新订阅即刻恢复**。
- 🪶 **极致轻量化（96MB~128MB 小容器稳跑）**：摒弃动辄吃几百 MB 内存的重型面板，采用静态裁剪内核 `sing-box-lite` + 零常驻定时脚本，**运行时物理内存仅占 `~12MB`**，彻底告别超微容器 OOM。
- 🔒 **全加密私有门户（告别高危 Gist 与公开订阅转换）**：订阅服务运行在你自己的 Cloudflare Worker，节点密码与白名单全量经 `secret_text` 加密存储（源码零明文），内置**一人一密独立月流量账单**与**境外 IP 防泄露告警**。
- 🚀 **大陆跳跃抗 QoS + 海外链式救活廉价原生 IP**：大陆入口纯 UDP Hysteria 2 十端口离散跳跃抗流控；海外通过 `detour` 链式中转拉起 \$0.10/月的欧美垃圾线路原生解锁机（自带内嵌 WARP IPv6 零内存救活“送中”IP）。
- 🔌 **全商家双模通吃**：既原生集成**独角鲸云 API**（市场防坑筛选、三网测速、自动开端口），也支持**任意第三方普通 SSH NAT / 独立 VPS**（含 1:1 端口段无特权多端口直监，兼容 Alpine 与 Debian/Ubuntu）。

---

## 🏗️ 全栈技术架构总览

[![点击查看完整技术架构详解](https://img.shields.io/badge/%F0%9F%93%90_%E7%82%B9%E5%87%BB%E9%98%85%E8%AF%BB-%E5%AE%8C%E6%95%B4%E9%A1%B9%E7%9B%AE%E6%8A%80%E6%9C%AF%E6%9E%B6%E6%9E%84%E7%99%BD%E7%9A%AE%E4%B9%A6_(ARCHITECTURE.md)-6f42c1?style=for-the-badge)](docs/ARCHITECTURE.md)

```mermaid
flowchart TB
    subgraph Client["📱 终端客户端层 (永久固定订阅域名)"]
        Apps["sing-box 1.14+ / Clash Mihomo / Shadowrocket / v2rayN"]
    end

    subgraph ControlPlane["☁️ Cloudflare 边缘控制面 (零代理流量 · 源码零明文)"]
        Zone["纯净主域名 Zone (强制 ECH=off · HSTS · WAF · 15次/10s 限频)"]
        Worker["sub-portal Worker (Encrypted secret_text 动态渲染一人一密订阅)"]
        KV[("PORTAL_KV (按月分桶流量账单 & 7d 境外 IP 泄露审计)")]
        Zone --> Worker
        Worker <--> KV
    end

    subgraph DataPlane["⚡ 超微 NAT 容器数据面 (~12MB RAM · 随时低成本换机热替换)"]
        Entry["🇯🇵/🇭🇰/🇸🇬 亚太优化入口 NAT (纯 UDP Hy2 · 10端口离散跳跃 · SPKI 指纹钉扎)"]
        Exit["🇺🇸/🇪🇺 海外廉价落地 NAT/VPS (VLESS-Reality TCP / Hy2 热备)"]
        WARP["🌐 可选内嵌 WireGuard (Zero Trust WARP IPv6 零进程防送中)"]
        Entry ==>|"海外骨干网 detour / dialer-proxy 链式中转"| Exit
        Exit -.->|"Google / Gemini 域名按需分流"| WARP
    end

    subgraph Ops["🛠️ 本地自动化与云端透明构建"]
        CLI["natnet.py 统一 CLI / AI Agent Skill"]
        GH["GitHub Actions (从 SagerNet/sing-box 官方源码自动构建 sing-box-lite)"]
        GH -.->|"SHA256 校验拉取"| CLI
    end

    Apps -->|"1. 国内直连拉取订阅 (3网段清洁CF IP容灾)"| Zone
    Apps ==>|"2. 大陆抗流控加密数据流"| Entry
    Exit ==>|"3. 原生纯净 IP 出站"| Internet(("🌍 Global Internet"))
    Entry -.->|"4. 1h 增量 HMAC 上报 (空闲 0 请求)"| Worker
    Exit -.->|"4. 1h 增量 HMAC 上报 (空闲 0 请求)"| Worker
    CLI -->|"API 自动编排"| ControlPlane
    CLI -->|"SSH 免密加固部署"| DataPlane
```

> [!NOTE]
> **关于本仓库 Releases 中 `sing-box-lite` 预编译内核的透明说明**：  
> 上游 `SagerNet/sing-box` 官方发布的预编译包默认**未编入 `with_v2ray_api` 模块**（无法支持一人一密流量统计）且包含大量客户端冗余组件。本仓库右侧 Releases 中的 `sing-box-lite` **绝非本地手工黑盒打包**，而是由仓库公开的 [`.github/workflows/build-singbox-lite.yml`](.github/workflows/build-singbox-lite.yml) 在 GitHub 官方云端直接拉取 `SagerNet/sing-box` 官方源码静态裁剪构建（仅保留 `quic / utls / wireguard / v2ray_api`，构建日志与 `SHA256SUMS.txt` 全公开可查）。你也可以随时 Fork 本仓库自行触发 Actions 编译并在 `.env` 中修改 `SINGBOX_LITE_REPO` 指向自己的仓库。

---

## 📋 部署前必读：4 步前置准备清单 (Prerequisites)

在点击上方「手动指南」或「AI 指南」开跑前，请提前准备好以下 4 项基础原料：

### 1. 域名与 Cloudflare 控制面准备（必选，约 \$1~\$2/年）
- **未墙纯净域名 1 个**：可在 Spaceship、Namesilo、Porkbun 等注册一个冷门后缀或普通 `.xyz` / `.top` 域名。由于该域名用于国内客户端直连拉取订阅及小鸡上报流量，**请确保域名未被 GFW 污染**。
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

部署完成后，访问 `https://sub.<你的域名>/?token=<白名单Token>` 即可打开带离线二维码与拓扑状态页的私有控制台，支持以下全部现代客户端：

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

# 3. 部署或更换节点（IP 被封后换新机重跑此步，客户端刷一下订阅即恢复！）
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

- 🏗️ **[完整项目技术架构详解 (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)**：控制面/数据面解耦、加密分片、端口跳跃与零常驻计费白皮书。
- 🛠️ **[手动部署完整指南 (`docs/MANUAL_GUIDE.md`)](docs/MANUAL_GUIDE.md)**：从零申请到一键上线的分步实操手册。
- 🤖 **[AI 全托管执行指南 (`docs/AI_AGENT_GUIDE.md`)](docs/AI_AGENT_GUIDE.md)**：直接复制给 AI 编程助手的自动化部署 Prompt 与长期 Skill 挂载方法。
- 🌐 **[IP“送中”治理：内嵌 Zero Trust WARP IPv6 分流指南 (`docs/WARP_IPV6_GUIDE.md`)](docs/WARP_IPV6_GUIDE.md)**：在 128MB 无原生 IPv6 容器上零内存开销解锁 Google / Gemini。
- 🩺 **[全栈实战故障排障宝典 (`docs/TROUBLESHOOTING.md`)](docs/TROUBLESHOOTING.md)**：涵盖 ECH 连接重置、TUN Hairpin 自环、小容器 OOM 判别、VLESS vs Hy2 组链原理等生产踩坑总结。

---

## ⚖️ 合规声明与开源许可

本项目基于 [MIT License](LICENSE) 开源，仅用于超微型 Linux 容器资源调优、边缘 Serverless 网关安全架构及跨境企业/学术网络通信技术研究。请严格遵守所在国家或地区法律法规及云服务商服务条款（ToS），切勿用于任何违法违规用途。
