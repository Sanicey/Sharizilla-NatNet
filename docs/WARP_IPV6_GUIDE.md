# 🌐 IP“送中”治理：轻量内嵌 Zero Trust WARP IPv6 分流指南

超低价欧美机房原生 IPv4（如部分 \$0.10~\$0.30/月的廉价宿主机）有时因历史滥用被 Google / Gemini / OpenAI 判定为非服务区或强制跳转香港/中国区（俗称“送中”）。

在 `96MB~128MB` 的超微型 NAT 容器中，直接安装官方 `cloudflare-warp` (`warp-cli`) 常驻进程会吃掉 `50~80MB` 内存导致容器瞬间 OOM 被杀。**Sharizilla-NatNet** 原生支持基于 `sing-box` 内嵌 WireGuard Endpoint 的**零额外进程、零额外内存开销 WARP IPv6 分流方案**。

---

## 1. 核心原理：为什么走 WARP IPv6 而不是 IPv4？

1. Cloudflare Zero Trust 免费计划（50 席位）不含专属出口 IPv4，其共享 IPv4 出口池（`104.28.x.x`）访问 `gemini.google.com` 极易触发 Google `/sorry/index` 验证码拦截。
2. 但 WireGuard 隧道建立在 IPv4 UDP 之上（**你的 NAT 小鸡本身完全不需要拥有原生 IPv6！**），隧道内部自带干净的 **Cloudflare WARP IPv6 出口（`2a09:bac1:...`）**。
3. 本项目的 `deploy_node.py` 检测到落地机存在 `/root/zero_trust_credentials.json` 时，会自动生成内嵌 `warp-ep` 端点与专用 `warp-user` 路由：对 Google / Gemini 全系 24 个域名后缀强制通过隧道内 `dns-warp` 解析为 `ipv6_only` 直通解锁，其余站点保持 `prefer_ipv6` / 原生 IPv4 自动回退，且重新部署节点时**100% 自动保留不丢失**。

```text
[客户端订阅 (开启现代 FakeIP 传递真实域名)]
  ├── 🇺🇸 落地-中转        ──[普通 UUID]─────▶ 机房原生 IPv4 直接出站 (低延迟通用流量)
  └── 🇺🇸 落地-中转WARP    ──[warp-user]────▶ sniff + dns-warp (Google=ipv6_only)
                                                    │
                                                    ▼
                                          [内嵌 endpoints: warp-ep]
                                       (2a09:bac1:... 零常驻进程解锁 Gemini/Google)
```

---

## 2. 三步接入实操流程

### 第一步：提取 WireGuard (WARP) 凭据
你可以使用免费 Cloudflare Zero Trust 账号或标准 `wgcf` 生成一组 WireGuard 凭据，提取以下字段：
- `private_key`：本机 WireGuard 私钥
- `v4_addr`：隧道内网 IPv4（如 `"172.16.0.2/32"`）
- `v6_addr`：隧道内网 IPv6（如 `"2606:4700:110:8xxx::x/128"`）
- `peer_endpoint`：默认 `"162.159.193.3"`（或就近优选 Endpoint IP）
- `peer_port`：默认 `2408`
- `peer_pub`：默认 `"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="`
- `reserved`：（可选）3 字节整型数组，如 `[12, 34, 56]`

### 第二步：将凭据写入目标海外落地机
通过 SSH 登录你的海外落地机，创建权限为 `600` 的 `/root/zero_trust_credentials.json`：

```bash
cat << 'EOF' > /root/zero_trust_credentials.json
{
  "private_key": "替换为你的_WireGuard_Private_Key",
  "v4_addr": "172.16.0.2/32",
  "v6_addr": "2606:4700:110:8000::2/128",
  "peer_endpoint": "162.159.193.3",
  "peer_port": 2408,
  "peer_pub": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
}
EOF
chmod 600 /root/zero_trust_credentials.json
```

### 第三步：重新运行节点部署自动激活
在本地回到 `Sharizilla-NatNet` 目录，对该落地机重跑一次部署命令（会自动检测 `/root/zero_trust_credentials.json` 并注入 `warp-ep` 与 `warp-user` 分流规则）：

```bash
# 独角鲸云落地机示例：
python natnet.py deploy-vpn <落地机_VM_UUID> --label "🇺🇸 美东" --enable-vless-exit

# 通用 SSH 落地机示例：
python natnet.py deploy-ssh --host <落地机IP> --ssh-port <SSH端口> \
  --udp-ports "<UDP端口段>" --enable-vless-exit --vless-port <TCP端口> --label "🇺🇸 美东" --region US
```

> **客户端注意事项**：使用门户生成的 `/sing-box.json` 或 `/clash.yaml` 订阅时已默认配置好现代 `FakeIP`，确保客户端将真实域名发往落地机触发 IPv6 分流解析；若手动自写客户端规则，请确保开启 `FakeIP` 或远程域名嗅探。
