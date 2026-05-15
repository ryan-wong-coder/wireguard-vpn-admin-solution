# 方案说明

## 核心问题

VPN 本身需要一个可被客户端访问的固定入口。当企业没有固定公网 IP 时，可以让内网服务器主动连出到一台廉价公网服务器，公网服务器只承担入口和中转角色。

## 设计取舍

| 方案 | 优点 | 限制 |
| --- | --- | --- |
| 公网服务器做 WireGuard Hub | 简单、稳定、客户端原生支持好 | 需要一台固定公网 IP 服务器 |
| 内网服务器主动连出 | 不需要内网公网 IP，不需要改运营商网络 | 需要内网网关保持在线 |
| 内网网关做 NAT | 不改内网主路由器，落地快 | 内网服务看到的来源是网关 IP |
| 管理后台只在 VPN 内开放 | 避免公网暴露密码登录面 | 管理员必须先连 VPN |

## 数据流

```mermaid
sequenceDiagram
  participant U as 员工终端
  participant H as 公网 WireGuard Hub
  participant G as 内网网关
  participant R as 内网资源
  U->>H: WireGuard UDP
  G->>H: WireGuard UDP + PersistentKeepalive
  U->>H: 访问内网网段
  H->>G: 根据 AllowedIPs 转发
  G->>R: NAT 后访问内网资源
  R-->>G: 响应
  G-->>H: 返回 VPN
  H-->>U: 返回客户端
```

## 为什么不直接公网暴露后台

管理后台可以生成和下载 VPN 私钥配置，一旦被公网爆破或被明文窃听，风险很高。因此默认只允许 VPN 网段访问。若必须公网管理，应至少配置 HTTPS、强密码、访问控制、登录限速和审计。
