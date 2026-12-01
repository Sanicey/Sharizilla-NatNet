# 🤖 AI 全托管执行指南 (AI Agent Autopilot Guide)

为什么用 AI Agent 执行这套流程体验会远超传统脚本？

在手动模式下，最折磨人的往往不是敲最后那行运行命令，而是**“填表前”的繁琐搬砖与“报错时”的排障**：
- 在普通 NAT 商家网页后台抄写 10 个零散的外网映射端口、核对内外网端口是 `1:1` 同端口还是 `DNAT` 异端口，手抄极易出错；
- 面对几十款廉价 NAT 套餐，挨个看描述避坑、跑三网测速挑入口机与落地机费时费力；
- 当本机挂着代理 TUN 导致 SSH 连不上目标小鸡（NAT Hairpin 自环）或 Token 漏勾某项权限时，AI 能直接读懂报错并自动规避或给出精确修复指令。

本指南支持 **Antigravity、Claude Code、Cursor、Windsurf、Codex CLI** 等任意具备终端执行能力的 AI 编程助手。

---

## 第一步：准备好你要喂给 AI 的最少原始信息

在呼叫 AI 前，你**不需要自己克隆仓库，也不需要手改任何配置文件**，只需随手记下（或直接从网页复制）以下几段原始文本：

1. **Cloudflare 信息**：
   - 你已托管在 Cloudflare 的**纯净主域名**（如 `example.com`）；
   - 你刚创建的 **Cloudflare Scoped API Token**（包含 Workers Scripts / Workers KV / Zone Settings / DNS / Zone WAF 编辑权限）。
2. **服务器 / NAT 容器信息（按实际情况提供其一或混搭）**：
   - **情况 A（你有独角鲸云账号）**：直接提供 `NARWHAL_API_KEY`。如果还没买机器，告诉 AI 你的预算（例如“预算 \$0.6/月以内帮我挑一台亚太直连入口和一台美国落地”）；如果已买好，直接让 AI 自己调 API 查实例列表即可！
   - **情况 B（你买了其他任意 NAT 小鸡或普通 VPS）**：直接把商家后台页面显示的**公网 IP、SSH 端口、root 密码、分配的端口范围/端口映射表网页文字（甚至截图）**原样粘贴给 AI！

---

## 第二步：复制以下「一键全托管 Prompt」发给你的 AI

将下方代码块完整复制，在末尾替换/粘贴你的实际参数后发送给 AI 助手即可启动全自动部署：

```markdown
请你帮我全自动部署开源项目 `Sharizilla-NatNet`（仓库地址：`https://github.com/Sharizilla/Sharizilla-NatNet.git`）。

### 执行要求与安全红线：
1. 先克隆仓库到当前工作目录，安装 `requirements.txt` 依赖，并仔细阅读仓库根目录的 `SKILL.md`、`README.md` 与 `natnet.py --help`。
2. **严格保护我的密钥安全**：将所有 Token、密码与配置仅写入被 `.gitignore` 忽略的本地 `.env`、`bootstrap.yaml` 或 `nodes_registry.json` 中，严禁提交到 Git。
3. **自动完成全流程**：
   - 根据我下方提供的 Cloudflare 信息写入 `.env`，运行 `python natnet.py init` 完成 `PORTAL_KV` 创建、域名 `ECH=off` 安全加固（若 WAF 权限不足则自动用 `--skip-waf` 降级）与 `sub-portal` Worker 部署。
   - 解析我提供的服务器信息：
     * 若是独角鲸云且我已买好机器，请先运行 `python natnet.py vms` 查看实例，区分亚太直连入口机与海外落地机后用 `deploy-vpn` 部署（若我尚未买机且要求选机，请先用 `market --safe-only` 与 `test-speed` 给出选购建议经我确认后再 `buy`）；
     * 若是其他普通 SSH NAT / VPS，请从我粘贴的面板信息中自动提取 IP、SSH 端口、密码、UDP 跳跃端口池与可用 TCP 端口（自动判断是 1:1 同端口段还是 DNAT 异端口映射），使用 `deploy-ssh` 部署。
   - 若我同时有「直连入口机」与「海外落地机」，请为落地机开启 `--enable-vless-exit`，并在部署完成后自动执行 `python natnet.py chain` 编排跨国链式中转节点。
4. 全部完成后，运行 `python natnet.py nodes` 核验，并清晰向我汇报：
   - 管理员专属订阅门户控制台 URL（含 Token）与各客户端订阅地址；
   - `/admin` 流量审计后台地址与密钥获取位置；
   - 提醒客户端分流注意事项（如 Shadowrocket 直连规则）。

---
### 我的原始配置信息如下（请自动提取解析）：
- Cloudflare 主域名：<在此填入你的域名，如 example.com>
- Cloudflare API Token：<在此填入你的 CF_API_TOKEN>
- 服务器 / NAT 信息（独角鲸云 API Key 或直接粘贴商家面板文字/截图）：
<在此粘贴你的 NARWHAL_API_KEY，或直接把 NAT 商家后台的 IP、SSH 端口、密码、端口映射表整段粘贴到这里>
- 需要额外创建的亲友白名单名称（可选）：<如：备用手机、家人iPad，不需要可留空>
```

---

## 第三步：（强烈推荐）将仓库挂载为常驻 AI 运维管家 (`SKILL.md`)

本仓库根目录已内置符合 Agent Skill 规范的 [`SKILL.md`](../SKILL.md)。首次部署完成后，你可以将整个 `Sharizilla-NatNet` 目录链接或复制到你常用 AI 工具的 Skills 目录（例如 Antigravity / Claude Code 的 `skills/natnet-ops/`），或直接在项目目录内打开 AI 对话。

此后你无需记住任何命令，日常只需对 AI 说大白话即可全自动运维：

- 💬 *“帮我给‘表弟’加一个独立订阅白名单，直接同步生效并把小火箭导入链接发我。”*
- 💬 *“查一下这个月各节点的流量消耗，看看有没有哪个 Token 出现境外 IP 泄露告警。”*
- 💬 *“我刚买了一台新的德国 \$0.15 NAT 小鸡，面板信息如下……帮我接进来挂在日本入口后面做链式中转。”*
- 💬 *“美国那台落地机访问 Google 被送中了，按仓库里的 `docs/WARP_IPV6_GUIDE.md` 帮我给它挂上 Zero Trust WARP IPv6 分流。”*
- 💬 *“旧域名快到期了，我把新域名 `newdomain.xyz` 绑进 Cloudflare 了，帮我一键平滑迁移控制面门户并更新所有小鸡的上报地址。”*
