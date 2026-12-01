# 🛠️ 手动部署完整指南 (Manual Deployment Guide)

本指南面向希望亲手配置参数、清晰掌控每一步执行过程的开发者与极客玩家。

在开始前，请确认你已阅读首页 [README 前置准备清单](../README.md#-部署前必读4-步前置准备清单-prerequisites)，手头已备好：
1. 一个已托管至 Cloudflare（状态为 `Active`）的未墙纯净域名（如 `example.com`）；
2. 一个 Cloudflare Scoped API Token；
3. 至少 1 台 NAT 容器或普通 VPS（独角鲸云 API Key，或任意商家的公网 IP + SSH 端口 + 密码 + 可用外网端口列表）。

---

## 第一阶段：克隆仓库与环境准备

在本地电脑（Windows PowerShell / macOS / Linux 终端）执行：

```bash
git clone https://github.com/Sharizilla/Sharizilla-NatNet.git
cd Sharizilla-NatNet

# 安装极简 Python 依赖 (paramiko, requests, PyYAML)
pip install -r requirements.txt
```

> **提示**：建议检查本机 `~/.ssh/id_ed25519.pub` 是否存在。若尚未生成过 SSH 密钥，可执行 `ssh-keygen -t ed25519` 一路回车生成——脚本首次连上小鸡时会自动注入该公钥并开启免密安全加固。

### 关于服务端精简内核 (`sing-box-lite`)
默认情况下，部署脚本会自动从本开源仓库的公开 GitHub Releases 下载经 SHA-256 校验的静态精简版 `sing-box-lite`（仅 ~39MB，支持 `amd64` 与 `arm64`，内置 `with_v2ray_api` 流量统计模块），**无需配置任何 GitHub Token**。
- 若你是 Fork 到自己的仓库使用，只需在自己仓库的 GitHub 页面点击 **Actions -> `Build Minimal Server sing-box` -> Run workflow** 编译一次，并在 `.env` 中设置 `SINGBOX_LITE_REPO=你的用户名/Sharizilla-NatNet` 即可。

---

## 第二阶段：一键全栈通关 vs 分步精细部署（二选一）

我们提供了两种完全等价的手动执行方式：**方式 A** 适合把所有信息一次性填在一张表里直接跑完；**方式 B** 适合逐条命令拆解执行（比如先用 CLI 逛独角鲸云市场选机买机）。

---

### ⚡ 方式 A：填好一张表，一行命令全自动通关（最省心推荐）

#### 1. 填写基础凭据 `.env`
复制 `.env.example` 为 `.env`：

```bash
cp .env.example .env
```

打开 `.env`，**只需要填入以下 2~3 行**（其余如 `CF_ACCOUNT_ID`、`CF_ZONE_ID`、`CF_PORTAL_KV_ID`、`PORTAL_ADMIN_KEY` 等留空即可，脚本会自动反查并生成强随机密钥回写进 `.env`）：

```ini
CF_API_TOKEN=填入你的_Cloudflare_API_Token
CF_PORTAL_ROOT_DOMAIN=example.com
# 若使用独角鲸云 API 模式，取消下一行注释并填入 Key；纯 SSH 其他 NAT 商家无需填写：
# NARWHAL_API_KEY=填入你的_独角鲸云_API_Key
```

#### 2. 填写拓扑编排表 `bootstrap.yaml`
复制 `bootstrap.example.yaml` 为 `bootstrap.yaml`：

```bash
cp bootstrap.example.yaml bootstrap.yaml
```

按你的实际机器修改 `bootstrap.yaml` 中的 `nodes` 与 `chains`（不需要的示例块直接删掉）：

- **如果你只有 1 台普通 SSH NAT 小鸡（假设商家分配了外网端口 `41001-41010`，SSH 端口 `41022`）**：
  ```yaml
  users:
    - "备用手机"

  nodes:
    - provider: ssh
      label: "🇯🇵 日本"
      region: "JP"
      host: "198.51.100.10"
      ssh_port: 41022
      ssh_user: "root"
      password: "你的SSH密码"
      udp_ports: "41001-41010"   # 1:1 内外同端口段 NAT 默认直接填区间即可！
      # 若商家面板是把多个外网端口转发到容器内部固定单端口（如 8443），再额外加一行：
      # guest_hy2_port: 8443

  chains: []
  ```

- **如果你是「亚太入口机 + 欧美廉价落地机」双机黄金组合（支持独角鲸云与普通 SSH 混搭）**：
  ```yaml
  nodes:
    # 1. 入口直连机（示例：独角鲸云 API 模式，传实例 UUID 自动开 10 个 UDP 端口）
    - provider: narwhal
      vm_id: "你的日本实例UUID"
      label: "🇯🇵 日本"
      enable_vless_exit: false

    # 2. 海外落地机（开启 enable_vless_exit 供日本机在海外中转连接）
    - provider: narwhal
      vm_id: "你的美南实例UUID"
      label: "🇺🇸 美南"
      enable_vless_exit: true
      client_down_limit: 60

  chains:
    - entry: "日本"
      exit: "美南"
      proto: "vless"
      title: "🇺🇸 美南-中转"
  ```

#### 3. 执行一键部署流水线

```bash
python natnet.py bootstrap --show-secrets
```

脚本将依次自动完成：
1. 查询域名并创建 `PORTAL_KV`，生成高强度管理员密钥；
2. 加固 Cloudflare 域名（强制 `ECH=off` 防国内连接重置、开启 HSTS、部署防扫描器 WAF 与 `15次/10s` 防爆破限频）；
3. 部署 `sub-portal` Worker、绑定 `sub.example.com` 自定义边缘证书、关闭裸 `workers.dev` 入口；
4. SSH 登录每台小鸡安装 `sing-box-lite`、配置 `GOMEMLIMIT` 防 OOM 软气囊、签发 ECDSA P-256 证书、挂载每小时零常驻流量上报器并核验服务存活；
5. 合成跨国链式中转节点，最终在终端直接打印你的**专属订阅门户链接**与**管理后台地址**！

---

### 🔧 方式 B：分步命令精细流（适合需要选机测速或逐步验证）

#### Step 1：配置 `.env` 并初始化 Cloudflare 私有门户
按上文填好 `.env` 中的 `CF_API_TOKEN` 与 `CF_PORTAL_ROOT_DOMAIN`（可选 `NARWHAL_API_KEY`），执行：

```bash
python natnet.py init --show-secrets
```
> 若你的 Cloudflare API Token 未勾选 `Zone WAF` 权限，可追加 `--skip-waf` 仅执行 SSL / 关闭 ECH 基础加固。

#### Step 2：（可选，独角鲸云用户）市场防坑选机与三网测速
```bash
# 筛选月付 <= $0.50 且商家说明不含“被墙/套CF/纯落地”的有货方案
python natnet.py market --max-price 0.50 --safe-only

# 对看中的母鸡发起中国移动/电信/联通三网实时 Ping 测速
python natnet.py test-speed <母鸡_MACHINE_ID>

# 下单购买（自动识别架构匹配 Alpine 镜像），或用 snipe 蹲守缺货神机
python natnet.py buy <方案_PLAN_ID>
python natnet.py vms
```

#### Step 3：部署直连入口机与海外落地机
- **独角鲸云实例**：
  ```bash
  # 部署直连入口机（纯 UDP Hysteria2 10 端口跳跃）
  python natnet.py deploy-vpn <入口机_VM_UUID> --label "🇯🇵 日本"

  # 部署海外落地机（额外加 --enable-vless-exit 开启海外中转落地入站）
  python natnet.py deploy-vpn <落地机_VM_UUID> --label "🇺🇸 美南" --enable-vless-exit --client-down-limit 60
  ```
- **任意其他 NAT / 普通 VPS 实例**：
  ```bash
  # 部署直连入口机
  python natnet.py deploy-ssh --host 198.51.100.10 --ssh-port 41022 --password "密码" \
    --udp-ports "41001-41010" --label "🇯🇵 日本" --region JP

  # 部署海外落地机（指定 1 个外网可用 TCP 端口 --vless-port）
  python natnet.py deploy-ssh --host 203.0.113.20 --ssh-port 51022 --password "密码" \
    --udp-ports "51001-51005" --enable-vless-exit --vless-port 51020 --label "🇺🇸 美南" --region US
  ```

#### Step 4：合成跨国链式中转节点
```bash
# 主力 TCP Reality 第二跳中转（单层拥塞控制，推荐日常主力）
python natnet.py chain --entry 日本 --exit 美南 --title "🇺🇸 美南-中转"

# 可选：额外生成一条纯 UDP Hy2 链式热备（当宿主机偶发 TCP 转发故障时无缝切换）
python natnet.py chain --entry 日本 --exit 美南 --proto hy2 --title "🇺🇸 美南-UDP中转"
```

---

## 第三阶段：日常运维与亲友分享

### 1. 导入客户端订阅
浏览器打开终端输出的门户控制台 `https://sub.<你的域名>/?token=<管理员Token>`：
- 页面内置**一键唤起导入按钮 (Deep Link)** 与**纯前端离线二维码**，支持 `sing-box 1.14+`、`Clash Verge Rev / Mihomo`、`iOS Shadowrocket`、`v2rayN` 直接扫码或复制订阅链接。
- **iOS Shadowrocket 特别提醒**：由于 `/shadowrocket.yaml` 为保护你的本地规则采用纯节点列表下发，建议在小火箭本地规则中添加一条 `DOMAIN-SUFFIX,<你的根域名>,DIRECT`，并在设置中关闭「通过代理更新订阅」，避免刷新订阅时穿过代理触发后台境外 IP 告警。

### 2. 给家人/朋友开通一人一密独立订阅
无需手改 JSON，一行命令自动为其生成专属订阅链接并在每台小鸡上分配独立密码（互不影响、独立计费）：

```bash
# 新增用户并立即同步至全部小鸡与门户
python natnet.py user add "家人iPad" --sync

# 吊销某用户的访问权限
python natnet.py user del "家人iPad" --sync
```

### 3. 查看每月流量统计与防泄露审计
- **网页端**：浏览器访问 `https://sub.<你的域名>/admin?key=<PORTAL_ADMIN_KEY>`（密钥在 `.env` 中查看）。
- **命令行**：直接运行 `python natnet.py audit` 即可在终端查看各节点流量、每人当月消耗及异常境外拉取告警。
