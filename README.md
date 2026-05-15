# WireGuard VPN Admin Solution

一个面向小型企业和团队的 WireGuard VPN + 内网穿透/回连方案。它适合“只有一台资源不多的固定公网 IP 服务器，内网服务器没有公网固定 IP”的场景：公网服务器作为 WireGuard Hub，内网网关主动连出，员工终端也连接 Hub，再通过内网网关访问公司内网。

本仓库包含：

- 一个无外部依赖的 Python 管理后台，可按人员和设备生成、吊销、恢复、下载 WireGuard 配置。
- 一个中文友好的 WireGuard 客户端下载页，可镜像官方 Windows / Android 安装包。
- Nginx、systemd、WireGuard 配置模板。
- 初始化管理员密码、拉取官方安装包的脚本。
- 中文部署、管理、用户使用文档。

## 适用架构

```mermaid
flowchart LR
  User["员工终端\nWireGuard Client"] --> Hub["公网服务器\nWireGuard Hub"]
  LanGw["内网服务器\n主动连出到 Hub"] --> Hub
  User --> Hub --> LanGw --> Lan["内网资源\n例如 192.168.110.0/24"]
  Admin["管理员"] --> AdminUI["VPN 内可访问的管理后台"]
  AdminUI --> Hub
```

默认只路由 VPN 网段和内网网段，不接管用户全部公网流量。

## 快速开始

1. 准备一台公网服务器，开放 UDP `51820` 和 HTTP `80`。
2. 准备一台内网服务器作为网关，它需要能主动访问公网服务器。
3. 在公网服务器安装 WireGuard、Nginx、Python 3，并创建 `wg0`。
4. 在内网服务器创建 WireGuard peer，开启 IPv4 转发和 NAT。
5. 部署 `admin/wg_admin.py` 与 Nginx 反代，让 `/admin/` 只允许 VPN 网段访问。
6. 用后台创建人员配置，用户下载 WireGuard 客户端并导入 `.conf`。

详细步骤见 [docs/DEPLOYMENT_GUIDE.zh-CN.md](docs/DEPLOYMENT_GUIDE.zh-CN.md)。

## 管理后台能力

- 登录认证，PBKDF2 哈希保存管理员密码。
- 按人员、设备、备注生成客户端配置。
- 自动生成客户端密钥对和 PresharedKey。
- 自动分配 VPN 地址。
- 写入服务端 `wg0.conf` 并重启 `wg-quick@wg0`。
- 查看最近握手、endpoint、收发流量。
- 下载客户端 `.conf`。
- 吊销和恢复配置。
- 创建后前端即时更新列表，无需手动刷新。

## 安全边界

本项目不会把管理后台直接暴露到公网。推荐做法是：

- 下载页可以公网访问，用于分发客户端安装包。
- 管理后台仅允许 VPN 网段访问，例如 Nginx `allow 10.88.0.0/24; deny all;`。
- 未配置 HTTPS 前，不要把管理后台开放到公网。
- 不要提交 `clients/`、`qr/`、`auth.json`、真实 `wg0.conf`、安装包二进制到 Git。

## 目录结构

```text
admin/
  wg_admin.py                  # 管理后台主程序
  wg-admin.service             # systemd service 示例
  nginx-admin-location.conf    # Nginx /admin/ 反代示例
web/
  index.html                   # 中文客户端下载页
scripts/
  fetch-wireguard-packages.sh  # 拉取官方安装包到 web/downloads
  init-admin-auth.py           # 初始化管理员 auth.json
  install-admin.sh             # 安装管理后台到 /opt/wg-admin
templates/
  *.example                    # WireGuard / Nginx / 环境变量模板
docs/
  *.md                         # 中文部署与使用文档
```

## 免责声明

这是一个轻量运维方案模板，适合小团队快速落地。正式生产环境请结合自己的审计、备份、证书、日志、密钥管理和变更审批制度使用。
