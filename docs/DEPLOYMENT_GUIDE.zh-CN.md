# 部署指南

## 1. 服务器角色

| 角色 | 说明 |
| --- | --- |
| 公网服务器 | 有固定公网 IP，运行 WireGuard Hub、Nginx 下载页、管理后台 |
| 内网网关 | 在公司内网，主动连接公网服务器，负责把 VPN 流量转发到内网 |
| 员工终端 | Windows、macOS、iOS、Android、Linux WireGuard 客户端 |

推荐地址规划：

| 项 | 示例 |
| --- | --- |
| VPN 网段 | `10.88.0.0/24` |
| 公网 Hub | `10.88.0.1/24` |
| 内网网关 | `10.88.0.2/32` |
| 客户端地址池 | 从 `10.88.0.10/32` 开始 |
| 内网网段 | `192.168.110.0/24` |

## 2. 公网服务器

安装基础组件：

```bash
sudo dnf install -y wireguard-tools nginx python3 curl
```

如果系统没有内核 WireGuard 模块，可以安装 `wireguard-go`，并让 `wg-quick@wg0` 使用 userspace 后端。

生成服务端密钥：

```bash
wg genkey | tee server.private | wg pubkey > server.public
chmod 600 server.private
```

参考 `templates/wg0-public.conf.example` 创建 `/etc/wireguard/wg0.conf`，然后启动：

```bash
sudo systemctl enable --now wg-quick@wg0
sudo wg show
```

## 3. 内网网关

安装 WireGuard：

```bash
sudo apt-get update
sudo apt-get install -y wireguard-tools iptables-persistent
```

参考 `templates/wg0-lan-gateway.conf.example` 创建 `/etc/wireguard/wg0.conf`，启动：

```bash
sudo systemctl enable --now wg-quick@wg0
```

开启转发和 NAT：

```bash
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-wireguard-forward.conf
sudo sysctl --system
sudo iptables -t nat -A POSTROUTING -s 10.88.0.0/24 -d 192.168.110.0/24 -o eno1 -j MASQUERADE
sudo netfilter-persistent save
```

把 `eno1` 替换为你的内网网卡名。

## 4. 下载页

部署静态页面：

```bash
sudo mkdir -p /var/www/wireguard-vpn
sudo cp -r web/* /var/www/wireguard-vpn/
sudo cp templates/nginx-site.conf /etc/nginx/conf.d/wireguard-vpn.conf
sudo nginx -t
sudo systemctl reload nginx
```

拉取官方安装包：

```bash
DEST=/var/www/wireguard-vpn/downloads bash scripts/fetch-wireguard-packages.sh
```

## 5. 管理后台

安装后台：

```bash
sudo bash scripts/install-admin.sh
sudo nano /etc/wg-admin/wg-admin.env
sudo python3 scripts/init-admin-auth.py --root /opt/wg-admin --username admin
sudo systemctl enable --now wg-admin
```

Nginx 只允许 VPN 网段访问后台：

```bash
sudo mkdir -p /etc/nginx/snippets
sudo cp admin/nginx-admin-location.conf /etc/nginx/snippets/wg-admin-location.conf
sudo nginx -t
sudo systemctl reload nginx
```

后台地址应使用 VPN 内网地址访问，例如：

```text
http://10.88.0.1/admin/
```

不要在没有 HTTPS 的情况下把后台开放到公网。

## 6. 验证

公网服务器：

```bash
sudo systemctl status wg-quick@wg0 --no-pager
sudo systemctl status wg-admin --no-pager
sudo wg show
curl -I http://127.0.0.1/admin/
```

内网网关：

```bash
sudo wg show
ping 10.88.0.1
```

客户端连接后：

```bash
ping 10.88.0.1
ping 10.88.0.2
ping 192.168.110.10
```
