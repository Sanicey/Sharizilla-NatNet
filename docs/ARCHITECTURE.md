# 🏗️ Sharizilla-NatNet 全景技术架构详解 (System Architecture)

本文档深入拆解 **Sharizilla-NatNet** 的全栈技术设计：如何用 **Cloudflare Free 边缘网络** 与 **\$0.10~\$0.50/月的 96MB~128MB 超微型 NAT 容器**，拼装出一套具备「换机不换订阅、防流控、防泄露、零常驻开销、一人一密独立计费」能力的现代组网体系。

---

## 1. 核心设计哲学：控制面与数据面彻底解耦

传统单机自建脚本最大的痛点在于**“节点即入口、IP 即配置”**——一旦某台 VPS 的 IP 被封禁或线路劣化，用户和所有分享亲友的手机、电脑客户端全部失效，必须逐台重新扫码导入新链接。

**Sharizilla-NatNet** 采用云原生网关思想，将系统一分为二：
- **铁打的控制面（Cloudflare Edge Portal）**：客户端永远只认你的私有订阅域名 `https://sub.<你的域名>`。它不转发任何代理流量（因此绝不触发 Cloudflare 代理封号条款），仅负责鉴权、动态渲染最新节点拓扑与收集流量统计。
- **流水的数据面（Disposable Ultra-Cheap NAT Nodes）**：底层 NAT 容器被视为随时可替换的廉价算力耗材。某台小鸡 IP 被封或到期不续时，只需花几毛钱新开一台，执行一行 `deploy-vpn` 或 `deploy-ssh`（约 30 秒），新 IP、新跳跃端口池与新证书指纹即自动加密同步至云端门户——**所有客户端只需点击一次「更新订阅」即可无感切换复活**。

```mermaid
sequenceDiagram
    autonumber
    actor Admin as 运维者 / AI Agent
    participant CLI as 本地 natnet.py
    participant GH as GitHub Actions (官方源码构建)
    participant CF as Cloudflare Edge (sub-portal + KV)
    participant Entry as 亚太入口 NAT (Hy2 10端口跳跃)
    participant Exit as 海外落地机 (VLESS-Reality / WARP)
    actor User as 终端客户端 (sing-box / Mihomo / 小火箭)

    Admin->>CLI: 执行 init / bootstrap / deploy
    CLI->>GH: 免 Token 下载并校验 SHA256 精简内核
    CLI->>Entry: SSH 注入内核 + ECDSA 钉扎证书 + GOMEMLIMIT + 定时上报器
    CLI->>Exit: SSH 部署海外落地入站 (+ 可选内嵌 WARP IPv6)
    CLI->>CF: 强制关闭 ECH + 部署加密 secret_text 门户 Worker

    User->>CF: GET /sing-box.json?token=xxx (国内直连 · 3网段清洁IP容灾)
    CF-->>User: 按 Token 动态下发专属一人一密配置与链式路由

    User->>Entry: 第一跳: Hysteria 2 (UDP 10端口每30s离散跳跃抗QoS)
    Entry->>Exit: 第二跳(海外骨干网): detour 转发至 VLESS-Reality
    Exit-->>User: 原生纯净 IPv4 / WARP IPv6 访问目标服务

    loop 每小时 crond 触发 (无流量则 0 请求直接退出)
        Entry->>CF: POST /api/metrics (POSIX od/awk 解码增量 + HMAC 签名)
        Exit->>CF: POST /api/metrics (按独立 uid 累加当月上下行字节)
    end
```

---

## 2. 边缘控制面架构 (`Cloudflare Worker + KV`)

### 2.1 为什么国内直连订阅域名必须关闭 `ECH`？
Cloudflare 默认对托管域名开启 **ECH (Encrypted Client Hello)**，会在 DNS `HTTPS` 记录中下发公用的 `cloudflare-ech.com` 外层握手标识，导致大陆客户端直连拉取订阅时在 TLS 握手阶段直接遭遇连接重置（`ERR_CONNECTION_RESET`）。
- `natnet.py init` 与 `cf harden-zone` 会自动调用 API 强制设置 `ech: off`、`ssl: strict`、开启 `HSTS`，并配置 **Custom WAF（拦截空 UA、漏洞扫描器与敏感路径探测）** 及 **`15次/10秒` 防爆破限频**，同时自动关闭 `*.workers.dev` 裸预览入口防绕过。

### 2.2 源码零明文：Encrypted `secret_text` 自动分片绑定
如果直接把节点密码、UUID 和白名单写进 `worker.js` 源码中，一旦只读 API Token 泄露，攻击者即可拉取源码拿走全部凭据。
- 本项目在上传 Worker 时（`update_worker_portal.py`），将源码中的敏感常量全部置空，改为通过 Cloudflare **Encrypted `secret_text` Bindings** 注入 `ADMIN_KEY`、`REPORT_SECRET`、`WHITELIST_JSON`、`NODES_JSON` 与 `ACCOUNTS_JSON`。
- 针对 Cloudflare 单个 Secret 的体积限制，内置了 **UTF-8 边界安全的自动分片器**：当节点或账号表超过 `4.5KB` 时自动切分为 `NODES_JSON_0`、`NODES_JSON_1`… 并在运行时无缝拼接，缩容时自动清理过期分片。

### 2.3 三网段清洁 CF IP 容灾（攻克 TUN 假握手黑洞死锁）
当客户端开启 `sing-box` TUN 透明代理时，`tun-in` 为嗅探域名会在毫秒级向浏览器/App 回发假 `SYN-ACK`，这会破坏操作系统原生的 Happy Eyeballs 多 IP 自动切换机制——一旦 DNS 返回的首个 Cloudflare Anycast IP 在当地运营商丢包，订阅更新就会陷入超时死锁。
- 门户下发的 `/sing-box.json` 与 `/clash.yaml` 为订阅域名专门构建了预置 **3 个不同网段公共清洁 CF Anycast IP**（支持 `CF_PORTAL_DIRECT_IPS` 自定义）的专属直连解析器（`connect_timeout: "2s"`），首个 IP 不通时 2 秒内自动切往下一网段直连更新。

### 2.4 四端自适应现代订阅引擎
同一套节点注册表，由 Worker 按请求路径与客户端特征实时渲染最优分流拓扑：
- **`/sing-box.json`**：适配 `sing-box 1.14.0+` 新标准（`type: "fakeip"` `198.18.0.0/15` + `store_fakeip`、前置拦截 `AAAA/HTTPS/SVCB` 防竞态、Google 24 个根域前置防 `@cn` 漏网、未知冷门国内域名 `dns-direct` 二次解析兜底、精准拦截海外 `443/udp` 同时保留国内 HTTP/3）。
- **`/clash.yaml`**：适配 `Clash Verge Rev / Mihomo`（`respect-rules: true` + 阿里云/腾讯云 DoH `direct-nameserver` 零 DNS 泄露分流）。
- **`/shadowrocket.yaml` & `/sub.txt`**：由于通用单行 Base64 URI 不支持跨客户端链式中转（`detour`），`/sub.txt` 对 v2rayN/NekoBox 下发纯直连节点 Base64，而识别到 iOS `Shadowrocket` User-Agent 时自动切换输出含 `dialer-proxy` 与端口跳跃的纯净 `proxies:` YAML（不覆写用户本地分流规则）。

---

## 3. 超微容器数据面与 `sing-box-lite` 构建链路

### 3.1 为什么不直接拉取 `SagerNet/sing-box` 官方预编译包？
上游 `SagerNet/sing-box` 官方发布的预编译包默认使用 `release/DEFAULT_BUILD_TAGS_OTHERS` 构建，包含 `gvisor, tailscale, cloudflared, openvpn, openconnect, usbip, clash_api, dhcp, acme` 等十余个重型模块，却**默认没有编译 `with_v2ray_api` 标签**（Alpine 官方 `apk` 软件源同理）：
1. 没有 `with_v2ray_api`，服务端就无法开启按用户维度的流量统计接口，一人一密流量审计将无法工作；
2. 冗余模块显著增加了二进制体积与小容器磁盘/内存水位。

为此，本仓库内置了完全公开透明的 [`.github/workflows/build-singbox-lite.yml`](../.github/workflows/build-singbox-lite.yml)：
- **100% 官方源码直编**：由 GitHub 官方托管 Runner 直接 `checkout` 上游 `SagerNet/sing-box` 指定版本 Tag 源码，静态交叉编译（`CGO_ENABLED=0`）`linux/amd64` 与 `linux/arm64` 双架构二进制。
- **最小化黄金 4 标签**：仅开启 `with_quic`（Hysteria 2 必需）、`with_utls`（REALITY 必需）、`with_wireguard`（内嵌 WARP 分流必需）、`with_v2ray_api`（本地回环流量统计必需），并在流水线内完成 HTTP/2 gRPC 冒烟自检后生成 `SHA256SUMS.txt` 发布至仓库 Releases。
- **可验证与可自建**：任何人均可在仓库 `Actions` 页面审计完整构建日志与哈希值；也可随时 Fork 本仓库一键跑出属于自己的 Release，在 `.env` 设置 `SINGBOX_LITE_REPO=你的账号/Sharizilla-NatNet` 即可无缝切换。

### 3.2 离散端口跳跃与「双形态 NAT 端口映射」无特权兼容
针对运营商对单端口长连接 UDP 流量的 QoS 限速，入口节点在 `30000~64500` 的 10 个频段区间内随机采样端口池（客户端每 `30s` 跳跃一次，单端口冷却 `270s`）。同时在服务端自动适配两类截然不同的 NAT 商家架构：
- **DNAT 异端口转发型（如独角鲸云 API 模式或传 `--guest-hy2-port 8443`）**：宿主机将 10 个外网 UDP 端口统一转发至容器内部 `:8443`，容器内 `sing-box` 仅监听单端口 `:8443`。
- **1:1 同端口段映射型（绝大多数普通 LXC/KVM NAT 商家，默认 `deploy-ssh` 模式）**：宿主机将外网 `41001-41010` 直接对应容器内 `41001-41010`。由于超低配无特权容器通常禁用了内核 `CAP_NET_ADMIN`（无法跑 `iptables REDIRECT`），部署引擎会自动在 `sing-box` 配置中生成共享同一套多用户凭据与证书的多端口监听组，**零特权要求即可跑通全套多端口跳跃与聚合流量统计**。

### 3.3 128MB 容器防 OOM 与安全基线
- **无感软气囊 (`GOMEMLIMIT`)**：自动探测容器内存（如 96MB 容器设 `72MiB`，128MB 容器设 `100MiB`），保持 Go 原生 `GOGC=100` 零额外 CPU 损耗，仅在突发高并发逼近容器硬顶前触发平滑 GC，运行时 `RssAnon` 稳定在 `10~15MB`。
- **双指纹证书钉扎与防 SSRF**：自动签发 10 年期 ECDSA P-256 证书，提取 `SHA-256` 与 `SPKI` 双指纹注入客户端订阅（无需购买公网证书即可实现防中间人劫持）；服务端路由内置 10 段私网/保留地址拦截与 `::/0` 裸 IPv6 快拒，杜绝代理 SSRF 风险。

---

## 4. 跨国链式中转与零进程 WARP IPv6 解锁

### 4.1 为什么默认采用「第一跳 UDP Hy2 + 第二跳 TCP VLESS-Reality」？
- **第一跳（大陆 $\rightarrow$ 亚太近邻入口）**：跨网跨境丢包与 UDP 流控最严重，使用 **Hysteria 2 + 10 端口跳跃 + Brutal** 抢占带宽抗丢包（并根据容器内核 UDP 缓冲区与地域智能收敛客户端声明速率防爆缓冲）。
- **第二跳（亚太入口 $\rightarrow$ 欧美廉价落地）**：走国际高速骨干网，若再套一层 Hysteria 2 会造成 **UDP-over-UDP 双层 Brutal 拥塞控制互相踩踏**。因此默认采用无 `flow` 流控锁的 **VLESS-Reality (TCP)** 作为内层隧道（单层拥塞控制效率最高）；同时支持额外挂载一条单端口 `--proto hy2` 链式节点作为纯 UDP 备份，防范共享宿主机偶发 TCP 转发中断。

### 4.2 零常驻内存救活“送中”IP（内嵌 `warp-ep`）
当超廉价落地机 IPv4 被 Google/Gemini 误判送中时，无需安装吃掉 60MB+ 内存的官方 `warp-cli`：引擎直接利用 `sing-box` 内嵌 WireGuard Endpoint 建立基于 IPv4 UDP 的双栈隧道，对 `warp-user` 的 Google/Gemini 域名通过隧道内 `dns-warp` 解析为干净的 **Cloudflare WARP IPv6 (`2a09:bac1:...`)** 出站，小鸡无需拥有原生 IPv6 且内存增量几乎为零。

---

## 5. 零常驻进程的一人一密流量统计闭环

为了在 128MB 容器上实现精准到“每个亲友每月用了多少 GB”的独立账单，同时做到 **0 Python 依赖、0 常驻监控进程**：
1. `sing-box-lite` 在容器内部回环 `127.0.0.1:10085`（绝不对外网暴露）开启 `v2ray_api` 按 `uid`（`u_admin`, `u_1`, `u_2`...）累计字节。
2. 系统 `crond` 每小时唤醒一次纯 POSIX Shell 脚本 `report-traffic.sh`：用 `curl --http2-prior-knowledge` 发送仅 **7 字节**的二进制 gRPC `QueryStats(reset=true)` 帧，通过系统自带 `od` 与 `awk` 原地解码 Protobuf 变长整数。
3. **空闲静默与断网自愈**：若过去 1 小时全员流量增量为 `0`，脚本直接退出（**0 HTTP 请求、0 Cloudflare KV 写入配额消耗**）；若有增量，使用独立单向密钥 `REPORT_SECRET` 计算 `HMAC-SHA256(nodeId.ts.body)` 签名上报至门户 `/api/metrics`（与后台管理密钥严格权限隔离）；若遇网络抖动上报失败，自动原子暂存至 `/var/lib/sing-box/traffic_pending.tsv` 待下一小时合并补报，不丢一字节账单。
