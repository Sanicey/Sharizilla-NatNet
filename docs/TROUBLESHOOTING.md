# 🩺 全栈实战故障排障宝典 (Troubleshooting Playbook)

本文档汇总了在超微型 NAT 容器（Alpine / Debian）、跨国链式中转、现代客户端（`sing-box 1.14+` / `Mihomo` / `Shadowrocket`）与 Cloudflare 边缘订阅门户生产运行中沉淀的核心避坑方案。

---

## 一、 Cloudflare 边缘门户与订阅拉取类

| 故障现象 | 根因定位 | 标准根治方案 |
| :--- | :--- | :--- |
| **国内网络直连访问 `https://sub.<你的域名>` 报 `ERR_CONNECTION_RESET` 或 TLS 握手被重置** | Cloudflare 默认对新接入域名开启了 **ECH (Encrypted Client Hello)**，在 DNS HTTPS 记录中下发公用 `cloudflare-ech.com` 外层 SNI，触发防火墙无差别阻断。 | 运行 `python natnet.py cf set-ech --mode off` 或 `python natnet.py init` 强制关闭该域名的 `ECH`。 |
| **开启 `sing-box` TUN 透明代理后，浏览器或手机 SFA 刷新订阅偶发 `ERR_TIMED_OUT` / `connection reset by peer`** | 1. Cloudflare 免费版分配的 Anycast IP 对中个别网段（如部分 `104.21.x.x`）在当地运营商直连侧丢包；<br>2. TUN 为嗅探 SNI 会在毫秒级回发假 `SYN-ACK`，破坏系统原生 Happy Eyeballs 切备用 IP 机制导致死锁。 | 门户 `/sing-box.json` 与 `/clash.yaml` 已内置三网段清洁 CF Anycast IP 故障转移（`2s` 超时自动切备用 IP）。若仍遇个别地区不通，可在 `.env` 设置 `CF_PORTAL_DIRECT_IPS=清洁IP1,清洁IP2,清洁IP3` 后执行 `python natnet.py sync-portal`。 |
| **`/admin` 后台频繁提示白名单账号出现「7天境外 IP 访问告警」，但明明没泄露订阅** | 客户端在挂着全局代理或规则未放行订阅域名时自动刷新了订阅，导致请求穿过你的海外代理小鸡打到了 Cloudflare 门户。 | `/sing-box.json` 与 `/clash.yaml` 已内置控制面直连放行；**iOS Shadowrocket 用户**请在本地规则手动添加 `DOMAIN-SUFFIX,<你的根域名>,DIRECT`，并在设置中关闭「通过代理更新订阅」。 |
| **运行 `natnet.py init` 时报 `安全中止 (Fail-Closed): 读取现有 Custom WAF 规则集失败 (HTTP 403)`** | 你创建的 Cloudflare Scoped API Token 未勾选 `Zone -> Zone WAF -> Edit` 权限。为防止覆盖同域名已有规则，工具触发了安全熔断。 | 在 Cloudflare 后台为该 Token 补上 `Zone WAF: Edit` 权限，或者直接加参数运行 `python natnet.py init --skip-waf`（仅执行 SSL/关闭 ECH 与门户部署）。 |

---

## 二、 SSH 连接与超微 NAT 容器运维类

| 故障现象 | 根因定位 | 标准根治方案 |
| :--- | :--- | :--- |
| **运行 `deploy-vpn` / `deploy-ssh` 时报 `Error reading SSH protocol banner` (`EOFError`) 或连接超时** | 1. **NAT Hairpin 自环**：你本机当前正开着 `sing-box` / `Clash` TUN 透明代理，且选中的恰恰就是**正准备 SSH 部署的那台目标小鸡**，导致目标小鸡公网 IP 流量绕进自身隧道自环丢弃；<br>2. 部分地区运营商对廉价 NAT 小鸡公网 IP 实施了入向 TCP 干扰。 | 1. 若正在重部署已上线的节点，先在本机代理客户端**切换选中另一台节点**（或暂时关掉 TUN）再执行命令；<br>2. 若大陆直连 SSH 该海外落地机不通，可开启本机代理走已部署好的亚太入口机代理连接 SSH。 |
| **96MB / 128MB 容器在商家面板显示内存占用 60~80MB，担心快要 OOM？** | Linux 容器面板统计的内存通常包含大量可随时零成本回收的文件系统缓存（`Page Cache` / `cgroup file`）。真正决定是否 OOM 的是进程匿名物理内存 `RssAnon`。 | 本项目已自动卸载 `vim` 等臃肿包并注入 `GOMEMLIMIT`（96MB 设 `72MiB`，128MB 设 `100MiB`），`sing-box-lite` 真实 `RssAnon` 仅 `10~15MB`。可通过 `grep RssAnon /proc/$(pidof sing-box)/status` 查看真实占用。 |
| **普通第三方 NAT 小鸡部署后客户端连不上 Hysteria 2，但 SSH 正常且 `sing-box` 进程存活** | 混淆了商家端口映射模式：部分商家将外网端口 `41001-41010` **1:1 同端口**映射进容器，而另一些商家要求把外网端口 DNAT 转发到容器内固定单端口（如 `8443`）。 | • **1:1 同端口段 NAT**：运行 `deploy-ssh` 时**不要传** `--guest-hy2-port`（默认让 `sing-box` 直接监听 `41001..41010`）；<br>• **异端口 DNAT 转发**：在商家面板确认容器内目标端口后传入 `--guest-hy2-port 8443`。 |

---

## 三、 跨国链式中转与分流协议原理类

| 常见疑问 / 现象 | 底层原因解析 | 最佳实践建议 |
| :--- | :--- | :--- |
| **为什么跨国链式中转默认第二跳用 `VLESS-Reality (TCP)` 且不开启 `flow` (`xtls-rprx-vision`)？** | 1. 第一跳入口机已采用 Hysteria 2（UDP QUIC + Brutal 拥塞控制），若第二跳默认再用 Hy2 会产生 **UDP-over-UDP 封装开销与双层 Brutal 互相抢占缓冲**；<br>2. 在 `detour` / `dialer-proxy` 已有加密隧道内嵌套 VLESS 时，开启 `xtls-rprx-vision` 流控锁易引发嵌套握手冲突。 | 日常主力链式中转保持默认 `--proto vless`（单层拥塞控制效率最高、延迟最稳）。 |
| **什么时候应该启用 `--proto hy2` 纯 UDP 链式热备？** | 极少数共享 NAT 宿主机偶发上游 TCP 端口转发故障（导致落地机的外网 TCP 端口不通，但 UDP 端口依然存活）。 | 可额外执行一条 `python natnet.py chain --entry 日本 --exit 美南 --proto hy2 --title "🇺🇸 美南-UDP中转"` 作为备用节点——脚本会自动禁用第二跳多端口跳跃并收敛内层 Brutal 速率防止爆缓冲。 |
| **为什么通用 Base64 订阅 (`/sub.txt`) 里只有直连节点，没有「xx-中转」链式节点？** | 传统 `vless://` / `hysteria2://` 单行分享链接标准不存在跨客户端通用的前置代理（`detour`）字段；若强行塞入落地机裸 VLESS 链接，大陆直连 TCP 会直接超时变成死节点。 | • **Windows / macOS / Android**：强烈推荐使用 `/sing-box.json` 或 `/clash.yaml` 订阅（原生完整支持链式中转）；<br>• **iOS Shadowrocket**：直接使用 `/shadowrocket.yaml`（或直接填 `/sub.txt`，门户识别到小火箭 UA 会自动切换下发含 `dialer-proxy` 的原生 YAML）。 |
