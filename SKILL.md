---
name: sharizilla-natnet-ops
description: Sharizilla-NatNet 超微 NAT 容器组网与 Cloudflare 边缘私有订阅门户自动化运维。支持独角鲸云 API 与任意第三方 SSH NAT/VPS 节点部署、Hysteria2 离散端口跳跃、海外跨国链式中转、一人一密白名单流量审计与域名平滑迁移。
---

# Sharizilla-NatNet AI Agent 运维执行规范 (`SKILL.md`)

本 Skill 指导 AI Agent 使用仓库根目录的统一 CLI `natnet.py` 完成从零开箱初始化、节点选机/部署、跨国链式编排到日常一人一密白名单与流量审计的全生命周期运维。

---

## 1. 安全与架构铁律（Agent 必守红线）

1. **凭据本地隔离**：所有敏感配置仅可写入项目根目录的 `.env`、`bootstrap.yaml` 与 `nodes_registry.json`（均已被 `.gitignore` 忽略），**严禁写入可被提交的代码或文档，严禁将任何 VPS 节点连接 IP 开启 Cloudflare CDN 代理 (`proxied: true`)**。
2. **国内直连控制面必须关闭 ECH**：Cloudflare 托管的订阅根域名（`CF_PORTAL_ROOT_DOMAIN`）必须保持 `ech: off`（`python natnet.py init` 或 `python natnet.py cf harden-zone` 会自动强制关闭），否则下发 `cloudflare-ech.com` 会在大陆网络触发 TLS 连接重置。
3. **大陆入口纯 UDP 跳跃 + 海外链式落地解耦**：
   - 大陆直连入口机默认仅部署纯 Hysteria 2（多端口离散跳跃 + ECDSA P-256 指纹钉扎），不暴露易被封禁的大陆裸 TCP。
   - 仅当某台海外廉价机器作为跨国链式中转落地机时，为其追加 `--enable-vless-exit`（无服务端 `flow` 锁），再通过 `python natnet.py chain --entry <入口> --exit <落地>` 合成链式节点。
4. **购买/删机/删节点前先确认**：执行 `buy`（扣费买机）、`action stop`、或 `chain --delete --cascade` 等变更前，先向用户展示目标方案或节点明细并获得确认。

---

## 2. 标准初始化与部署工作流 (SOP)

### SOP 1：从零初始化 Cloudflare 私有门户
1. 将用户提供的 `CF_API_TOKEN` 与 `CF_PORTAL_ROOT_DOMAIN`（及可选 `NARWHAL_API_KEY`）写入 `.env`。
2. 运行初始化命令（自动反查 `CF_ACCOUNT_ID` / `CF_ZONE_ID`、创建 `PORTAL_KV`、生成高熵 `PORTAL_ADMIN_KEY` 与 `PORTAL_REPORT_SECRET`、加固域名并部署 `sub-portal` Worker）：
   ```bash
   python natnet.py init
   ```
   *(若用户 Token 未授予 WAF 规则集权限导致 403 Fail-Closed 中止，改用 `python natnet.py init --skip-waf` 完成基础 TLS/ECH 加固与门户部署。)*

### SOP 2：解析并部署节点（双模式）
- **模式 A：独角鲸云实例 (`NARWHAL_API_KEY` 已配置)**
  1. 查看现有实例或筛选市场方案：
     ```bash
     python natnet.py vms
     python natnet.py market --max-price 0.50 --safe-only
     python natnet.py test-speed <MACHINE_ID>
     ```
  2. 部署入口机或海外落地机（API 自动申请 10 个离散 UDP 跳跃端口）：
     ```bash
     python natnet.py deploy-vpn <ENTRY_VM_ID> --label "🇯🇵 日本"
     python natnet.py deploy-vpn <EXIT_VM_ID> --label "🇺🇸 美南" --enable-vless-exit --client-down-limit 60
     ```

- **模式 B：任意第三方 SSH NAT 容器或普通 VPS（免云厂商 API）**
  1. 从用户粘贴的商家面板信息中提取：公网入口 `host`、外网 `ssh_port`、`password`（或本机 SSH 私钥）、可用外网 UDP 端口列表/范围 `udp_ports`，以及（若做落地机）1 个外网 TCP 端口 `vless_port`。
  2. **区分端口映射形态**：
     - **1:1 内外同端口段 NAT（最常见，如分配 `41001-41020` 直接映射到容器同端口）或独立 IP VPS**：**不要传 `--guest-hy2-port`**，脚本会让 `sing-box` 直接监听对应端口池，无需容器具备 `iptables` 权限。
     - **异端口 DNAT 映射（商家面板将多个外网 UDP 端口转发到容器内部同一固定端口如 `8443`）**：显式传入 `--guest-hy2-port 8443`（及 `--container-port 443`）。
  3. 执行部署：
     ```bash
     python natnet.py deploy-ssh --host <IP> --ssh-port <PORT> --password "<PWD>" \
       --udp-ports "41001-41010" --label "🇯🇵 日本" --region JP
     ```

### SOP 3：跨国链式中转编排
```bash
# 默认推荐 VLESS-Reality TCP 第二跳（避免双层 Brutal 拥塞控制叠加）
python natnet.py chain --entry 日本 --exit 美南 --title "🇺🇸 美南-中转"

# 可选：增加纯 UDP Hy2 第二跳热备（免疫上游宿主机偶发 TCP 转发故障）
python natnet.py chain --entry 日本 --exit 美南 --proto hy2 --title "🇺🇸 美南-UDP中转"
```

---

## 3. 日常高频运维指令

```bash
# 查看活跃节点池与多端订阅地址
python natnet.py nodes [--show-secrets]

# 增删查一人一密白名单用户（--sync 自动下发独立密码至全部小鸡并热更新门户）
python natnet.py user list [--show-secrets]
python natnet.py user add "亲友备注名" --sync
python natnet.py user del "亲友备注名" --sync

# 同步全员凭据/升级内核（修改 SINGBOX_LITE_VERSION 后执行）
python natnet.py sync-users

# 一键流量统计、余额巡检与 7d 境外 IP 泄露告警审计
python natnet.py audit
python natnet.py audit --reset-kv all
python natnet.py audit --reset-traffic <u_1|all>

# 更换订阅根域名平滑迁移
# 修改 .env 中 CF_PORTAL_ROOT_DOMAIN=<新域名>（清空旧 CF_ZONE_ID）后依次执行：
python natnet.py init
python natnet.py sync-users
```

---

## 4. 进阶参考手册

- 廉价落地机遭遇 Google/Gemini IP“送中”时，阅读 [docs/WARP_IPV6_GUIDE.md](docs/WARP_IPV6_GUIDE.md) 挂载内嵌 Zero Trust WARP IPv6 分流。
- 遇到 SSH `banner` 超时（TUN Hairpin 自环）、客户端 FakeIP 分流异常或小内存调优问题时，检索 [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)。
